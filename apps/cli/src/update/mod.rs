//! Cross-platform self-updater (`agentchat update`).
//!
//! Security & reliability guarantees:
//! - Confinement-aware: refuses mutating updates whenever a live/unreadable confine marker exists
//!   and gates source/origin overrides with TTY/TOFU checks (`state_dir/install.json`).
//! - Strict HTTPS-only transport (except exact loopback `http://127.0.0.1`, `localhost`, `[::1]`,
//!   or explicit `--releases file://...` in tests). Per-hop redirect policy blocks HTTPS->HTTP
//!   downgrades and remote-to-loopback/file SSRF.
//! - Zero remote shell piping (`curl | sh`): prefers `release.json` (with Ed25519 signature
//!   verification hook under domain `agentchat/v1/release-manifest`), falling back to
//!   `version.txt` + `SHA256SUMS`, and verifies digests before unpacking a single byte.
//! - Hardened pure-Rust archive extraction (`.tar.gz` and `.zip`): multi-member gzip byte cap,
//!   UTF-8-safe PAX parsing, ZIP64 sentinel rejection, LFH/CD reconciliation, Unix + DOS/NTFS
//!   symlink/reparse rejection, strict brand allowlist, and complete required binary set check.
//! - Transactional multi-binary swap under `<state_dir>/locks/self-update.lock` with fsynced
//!   `<state_dir>/update.journal` recovery, pre-swap `--version` smoke checks, Rule-A6 executable
//!   permission copy, unique `<bin_dir>/.agentchat-old/<tx_id>/` Windows quarantine, set-level
//!   rollback, supervisor-aware graceful restart, post-restart `daemon.status` health gate with
//!   automatic binary rollback, explicit `--rollback`, and read-only client drift checks.

pub mod archive;
pub mod drift;
pub mod fetch;
pub mod manifest;
pub mod progress;
pub mod report;
pub mod service;
pub mod swap;

use std::fs::{self, OpenOptions};
use std::io::{BufRead, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::{AppPaths as _, RuntimeProfile};
use agentchat_platform_portable::discover_endpoint;
use serde::Deserialize;

use crate::CliError;
use crate::ipc::{Target, is_stdin_tty, is_tty};
use crate::update::archive::extract_release_archive;
use crate::update::drift::{PendingClientPlan, apply_pending_client_plan, resolve_client_drift};
use crate::update::fetch::{
    canonical_origin, fetch_bytes, join_same_origin_release_url, sha256_hex,
    validate_archive_filename, validate_remote_url,
};
use crate::update::manifest::{
    InstallReceipt, InstalledReleaseMeta, PreviousInstallMeta, ReleaseVersion,
    SUPERVISOR_ON_DEMAND, TrustedReleaseKey, fetch_release_manifest, fetch_remote_version,
    lookup_sha256sum, resolve_releases_url, wall_clock_ms,
};
use crate::update::progress::{UpdateProgress, format_size, use_color};
use crate::update::report::{
    UpdateReport, VerificationLevel, format_client_drift_lines, format_post_update_tail,
    print_human_report, short_sha256,
};
use crate::update::service::{
    CommandRunner, DaemonRpc, IpcDaemonRpc, PreUpdateDaemonState, RealCommandRunner, RpcError,
    build_restart_advisory, check_split_install_supervisor, daemon_disabled, merge_observed_shims,
    preflight_daemon, restart_services_with_lock, stop_daemon_gracefully_with_lock,
    verify_daemon_health_gate,
};
use crate::update::swap::{
    FsOps, JournalPhase, RealFsOps, SMOKE_CHECK_TIMEOUT, UpdateJournal, acquire_update_lock,
    apply_explicit_rollback, canonicalize_install_path, gc_old_quarantines, make_executable,
    parse_smoke_version, pending_verifying_journal, preflight_explicit_rollback_backups,
    recover_interrupted_journal, rollback_journaled_binaries, stage_verify_and_swap,
    validate_install_dir,
};

/// Release version embedded from the Ring-0 single source of truth (`apps/installer/version.txt`).
pub const RELEASE_VERSION: &str = agentchat_brand::RELEASE_VERSION;

/// Maximum metadata response size (`manifest`, `install/unix`, `release.json`, `version.txt`, `SHA256SUMS`).
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;
/// Maximum downloaded release archive size (256 MiB).
pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum uncompressed archive payload size (512 MiB, decompression-bomb ceiling).
pub const MAX_UNCOMPRESSED_BYTES: usize = 512 * 1024 * 1024;
/// Timeout for metadata HTTP requests.
pub const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for downloading the release archive.
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
/// Timeout for service manager / post-update subprocesses.
pub const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for `clients apply --plan-stdin --yes` when `--apply-clients` is requested.
pub const APPLY_CLIENTS_TIMEOUT: Duration = Duration::from_secs(90);
/// Default post-restart `daemon.status` health gate timeout.
pub const HEALTH_GATE_TIMEOUT: Duration = Duration::from_secs(10);

/// CLI options for `agentchat update`.
#[derive(Clone, Debug, Default)]
pub struct UpdateOptions {
    pub check: bool,
    pub server: Option<String>,
    pub releases: Option<String>,
    pub from: Option<PathBuf>,
    pub bin_dir: Option<PathBuf>,
    pub no_restart: bool,
    pub apply_clients: bool,
    pub force: bool,
    pub allow_downgrade: bool,
    pub rollback: bool,
    pub yes: bool,
    pub json: bool,
}

/// Supported release archive container formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveFormat {
    TarGz,
    Zip,
}

/// Target OS/architecture tuple used to pick release archives and executable suffixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformTarget {
    pub os: &'static str,
    pub arch: &'static str,
    pub exe_suffix: &'static str,
    pub format: ArchiveFormat,
}

impl PlatformTarget {
    /// Detects the current host platform without target-OS conditional compilation (Rule A6).
    ///
    /// # Errors
    /// Returns `CliError::Usage` on unsupported OS or CPU architectures.
    pub fn current() -> Result<Self, CliError> {
        Self::from_env_consts(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Maps `std::env::consts::{OS, ARCH}` values to release naming conventions.
    ///
    /// # Errors
    /// Returns `CliError::Usage` on unsupported OS or CPU architectures.
    pub fn from_env_consts(os: &str, arch: &str) -> Result<Self, CliError> {
        let (rel_os, exe_suffix, format) = match os {
            "linux" => ("linux", "", ArchiveFormat::TarGz),
            "macos" => ("darwin", "", ArchiveFormat::TarGz),
            "windows" => ("windows", ".exe", ArchiveFormat::Zip),
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported operating system for self-update: {other}"
                )));
            }
        };
        let rel_arch = match arch {
            "x86_64" => "x86_64",
            "aarch64" => "aarch64",
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported CPU architecture for self-update: {other}"
                )));
            }
        };
        Ok(Self {
            os: rel_os,
            arch: rel_arch,
            exe_suffix,
            format,
        })
    }

    /// Canonical release target key (e.g. `linux-x86_64`, `darwin-aarch64`, `windows-x86_64`).
    #[must_use]
    pub fn target_key(&self) -> String {
        format!("{}-{}", self.os, self.arch)
    }

    /// Canonical release archive filename for this platform (e.g. `agentchat-linux-x86_64.tar.gz`).
    #[must_use]
    pub fn archive_name(&self, brand: &Brand) -> String {
        let ext = match self.format {
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::Zip => "zip",
        };
        format!("{}-{}-{}.{ext}", brand.bin_cli, self.os, self.arch)
    }

    /// Required binaries that every release archive MUST contain.
    #[must_use]
    pub fn required_archive_binaries(&self, brand: &Brand) -> Vec<String> {
        let install_bin = format!("{}-install", brand.bin_cli);
        [
            brand.bin_cli,
            brand.bin_daemon,
            brand.bin_mcp,
            install_bin.as_str(),
        ]
        .into_iter()
        .map(|base| format!("{base}{}", self.exe_suffix))
        .collect()
    }

    /// Returns the exact allowlisted executable filenames for `brand` on this platform.
    #[must_use]
    pub fn allowed_binaries(&self, brand: &Brand) -> Vec<String> {
        let install_bin = format!("{}-install", brand.bin_cli);
        [
            brand.bin_cli,
            brand.bin_daemon,
            brand.bin_mcp,
            brand.bin_tray,
            install_bin.as_str(),
        ]
        .into_iter()
        .map(|base| format!("{base}{}", self.exe_suffix))
        .collect()
    }
}

/// Injectable environment for deterministic unit and adversarial testing of `execute_update`.
pub struct UpdateEnv<'a> {
    pub current_version: &'a str,
    pub platform: PlatformTarget,
    pub is_interactive: bool,
    pub trusted_keys: &'a [TrustedReleaseKey],
    pub health_gate_timeout: Duration,
    pub health_gate_poll: Duration,
    pub fs_ops: &'a dyn FsOps,
    pub runner: &'a dyn CommandRunner,
    pub rpc: &'a dyn DaemonRpc,
}

impl std::fmt::Debug for UpdateEnv<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateEnv")
            .field("current_version", &self.current_version)
            .field("platform", &self.platform)
            .field("is_interactive", &self.is_interactive)
            .field("trusted_keys_count", &self.trusted_keys.len())
            .finish_non_exhaustive()
    }
}

/// Returns `true` when `agentchat update` should prompt inline to apply planned client config
/// updates (strictly interactive TTY across stdin/stdout/stderr, human output, non-check, non-yes,
/// and not already applied).
#[must_use]
pub(crate) fn should_prompt_apply_clients(
    opts: &UpdateOptions,
    report: &UpdateReport,
    stdin_tty: bool,
    stdout_tty: bool,
    stderr_tty: bool,
) -> bool {
    !opts.json
        && !opts.check
        && !opts.yes
        && !opts.apply_clients
        && !report.clients_applied
        && report.config_drift.planned_edits > 0
        && stdin_tty
        && stdout_tty
        && stderr_tty
}

/// Parses a `[Y/n]` prompt answer line.
///
/// Empty line (`Enter`) or `y` / `yes` (case-insensitive) accepts; EOF (`read_bytes == 0`),
/// `n` / `no`, or any unrecognized input declines (fail closed).
#[must_use]
pub(crate) fn parse_yes_default_answer(read_bytes: usize, line: &str) -> bool {
    if read_bytes == 0 {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes")
}

/// Renders the `! Clients` drift summary + plain-English reasons, prompts inline with `[Y/n]`,
/// optionally runs the safe `apply_pending_client_plan` path on confirmation, and writes the
/// post-update tail rows (`✓ Clients` if applied, or `→ Next step` if declined).
#[allow(
    clippy::too_many_arguments,
    reason = "injectable reader/writer/runner/target allow deterministic end-to-end prompt tests"
)]
pub(crate) async fn handle_interactive_client_prompt(
    target: &Target,
    platform: PlatformTarget,
    brand: &Brand,
    report: &mut UpdateReport,
    pending: &PendingClientPlan,
    color: bool,
    runner: &dyn CommandRunner,
    reader: &mut impl BufRead,
    writer: &mut impl std::io::Write,
) -> Result<(), CliError> {
    for line in format_client_drift_lines(&report.config_drift, color) {
        writeln!(writer, "{line}").map_err(|e| CliError::Io(format!("write client drift: {e}")))?;
    }
    if color {
        write!(
            writer,
            "  {}Apply these harness config updates now?{} {}[Y/n]{} ",
            progress::style::BOLD,
            progress::style::RESET,
            progress::style::MUTED,
            progress::style::RESET,
        )
        .map_err(|e| CliError::Io(format!("write prompt: {e}")))?;
    } else {
        write!(writer, "  Apply these harness config updates now? [Y/n] ")
            .map_err(|e| CliError::Io(format!("write prompt: {e}")))?;
    }
    writer
        .flush()
        .map_err(|e| CliError::Io(format!("flush prompt: {e}")))?;

    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| CliError::Io(format!("read prompt response: {e}")))?;
    if parse_yes_default_answer(n, &line) {
        refuse_if_confined(target, wall_clock_ms())?;
        let applied = apply_pending_client_plan(pending, platform, brand, runner)
            .await
            .map_err(|err| {
                if report.applied {
                    CliError::Io(format!(
                        "binaries updated, but applying harness config updates failed: {err} (re-run `{} update --apply-clients` to retry)",
                        brand.bin_cli
                    ))
                } else {
                    CliError::Io(format!(
                        "applying harness config updates failed: {err} (re-run `{} update --apply-clients` to retry)",
                        brand.bin_cli
                    ))
                }
            })?;
        report.clients_applied = applied;
    }

    write!(writer, "{}", format_post_update_tail(report, color, true))
        .map_err(|e| CliError::Io(format!("write report tail: {e}")))?;
    writer
        .flush()
        .map_err(|e| CliError::Io(format!("flush report tail: {e}")))?;
    Ok(())
}

/// Calm one-line hint printed on non-TTY `agentchat update` when unseen update-review features exist (`T-169`).
pub const UPDATE_REVIEW_HINT: &str =
    "New feature available (Attachments). Run `agentchat-install --update-review` to configure.";

/// Timeout for the quiet `agentchat-install --has-pending-update-review` probe.
const UPDATE_REVIEW_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns `true` when `agentchat update` should probe for pending update-review features (`T-169`).
#[must_use]
pub(crate) fn should_check_update_review(opts: &UpdateOptions, report: &UpdateReport) -> bool {
    !opts.json
        && !opts.check
        && !opts.rollback
        && !opts.no_restart
        && opts.bin_dir.is_none()
        && matches!(report.status.as_str(), "updated" | "up_to_date")
}

/// Returns `true` when `agentchat update` may launch the interactive `--update-review` TUI.
/// `--yes` runs always emit the calm non-blocking hint instead of blocking on a TUI.
#[must_use]
pub(crate) fn update_review_interactive_tty(
    opts: &UpdateOptions,
    stdin_tty: bool,
    stdout_tty: bool,
    stderr_tty: bool,
) -> bool {
    !opts.yes && stdin_tty && stdout_tty && stderr_tty
}

/// Locates `agentchat-install` next to `bin_dir` / the current executable, or in `PATH`.
#[must_use]
pub(crate) fn resolve_installer_bin(
    bin_dir: Option<&Path>,
    platform: PlatformTarget,
    brand: &Brand,
) -> Option<PathBuf> {
    let bin_name = format!("{}-install{}", brand.bin_cli, platform.exe_suffix);
    if let Some(dir) = bin_dir {
        let candidate = dir.join(&bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(&bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    which::which(&bin_name).ok().filter(|p| p.is_file())
}

/// Probes `<installer_bin> --has-pending-update-review` quietly; when exit code is 0, either
/// launches `<installer_bin> --update-review` attached to the user's TTY (interactive) or prints
/// [`UPDATE_REVIEW_HINT`] (non-TTY). Returns `true` when pending features were found.
pub(crate) async fn maybe_run_update_review(
    installer_bin: Option<&Path>,
    interactive_tty: bool,
    out: &mut dyn std::io::Write,
) -> bool {
    let Some(bin) = installer_bin else {
        return false;
    };
    let probe = tokio::time::timeout(
        UPDATE_REVIEW_PROBE_TIMEOUT,
        tokio::process::Command::new(bin)
            .arg("--has-pending-update-review")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output(),
    )
    .await;
    let Ok(Ok(output)) = probe else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    if interactive_tty {
        let _ = tokio::process::Command::new(bin)
            .arg("--update-review")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .status()
            .await;
    } else {
        let _ = writeln!(out, "{UPDATE_REVIEW_HINT}");
        let _ = out.flush();
    }
    true
}

/// Entrypoint for `agentchat update`.
///
/// # Errors
/// Fails on confinement refusal, missing TTY for overrides, invalid URLs, SSRF/origin violations,
/// checksum/signature mismatches, unsafe archives, lock contention, smoke-check/health-gate
/// failures, or I/O errors.
pub async fn run_update(target: &Target, opts: UpdateOptions) -> Result<(), CliError> {
    let platform = PlatformTarget::current()?;
    let rpc = IpcDaemonRpc::new(target);
    let runner = RealCommandRunner;
    let fs_ops = RealFsOps;
    let interactive = is_tty() || (opts.json && is_stdin_tty());

    let env = UpdateEnv {
        current_version: RELEASE_VERSION,
        platform,
        is_interactive: interactive,
        trusted_keys: &[],
        health_gate_timeout: HEALTH_GATE_TIMEOUT,
        health_gate_poll: Duration::from_millis(200),
        fs_ops: &fs_ops,
        runner: &runner,
        rpc: &rpc,
    };

    let progress = if !opts.json && is_tty() {
        UpdateProgress::interactive(Brand::CURRENT.display_name)
    } else {
        UpdateProgress::silent()
    };

    let result = execute_update_with_progress(target, &opts, &env, &progress).await;
    let header_printed = progress.is_interactive();
    let streamed_core = progress.streamed_core();
    progress.finish();
    drop(progress);
    let (mut report, pending_clients) = result?;

    if opts.json {
        let text =
            serde_json::to_string_pretty(&report).map_err(|e| CliError::Io(e.to_string()))?;
        println!("{text}");
        return Ok(());
    }

    let stdin_tty = std::io::stdin().is_terminal();
    let stdout_tty = std::io::stdout().is_terminal();
    let stderr_tty = std::io::stderr().is_terminal();
    let color = use_color(is_tty());

    if let Some(pending) = pending_clients
        && should_prompt_apply_clients(&opts, &report, stdin_tty, stdout_tty, stderr_tty)
    {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        handle_interactive_client_prompt(
            target,
            platform,
            &Brand::CURRENT,
            &mut report,
            &pending,
            color,
            &runner,
            &mut reader,
            &mut writer,
        )
        .await?;
    } else {
        print_human_report(&report, opts.check, color, header_printed, streamed_core);
    }

    if should_check_update_review(&opts, &report) {
        let report_bin_dir = (!report.bin_dir.is_empty()).then(|| Path::new(&report.bin_dir));
        let installer_bin = resolve_installer_bin(report_bin_dir, platform, &Brand::CURRENT);
        let interactive_tty =
            update_review_interactive_tty(&opts, stdin_tty, stdout_tty, stderr_tty);
        let mut stdout = std::io::stdout();
        let _ =
            maybe_run_update_review(installer_bin.as_deref(), interactive_tty, &mut stdout).await;
    }
    Ok(())
}

/// Core testable update workflow parameterized by [`UpdateEnv`].
///
/// # Errors
/// See [`run_update`].
#[cfg(test)]
pub async fn execute_update(
    target: &Target,
    opts: &UpdateOptions,
    env: &UpdateEnv<'_>,
) -> Result<UpdateReport, CliError> {
    let silent = UpdateProgress::silent();
    let (report, _pending) = execute_update_with_progress(target, opts, env, &silent).await?;
    Ok(report)
}

async fn execute_update_with_progress(
    target: &Target,
    opts: &UpdateOptions,
    env: &UpdateEnv<'_>,
    progress: &UpdateProgress,
) -> Result<(UpdateReport, Option<PendingClientPlan>), CliError> {
    let brand = Brand::CURRENT;
    let current = ReleaseVersion::parse(env.current_version)?;
    let explicit_bin_dir = opts.bin_dir.is_some();
    let bin_dir = resolve_bin_dir(opts.bin_dir.as_deref())?;
    let live_state_dir = target.paths.state_dir();
    let (state_dir, isolated_rehearsal) =
        resolve_effective_state_dir(&live_state_dir, &bin_dir, explicit_bin_dir)?;
    let user_agent = format!("{}-cli/{}", brand.bin_cli, env.current_version);

    // Mutating operations enforce confinement + TTY override guards BEFORE any writes or network I/O.
    if !opts.check {
        refuse_if_confined(target, wall_clock_ms())?;
        enforce_override_tty_gate(opts, &brand, env.is_interactive)?;
    }

    if opts.rollback {
        if opts.check {
            return Err(CliError::Usage(
                "`--rollback` cannot be combined with `--check`".into(),
            ));
        }
        let report = execute_rollback(
            target,
            &state_dir,
            &bin_dir,
            explicit_bin_dir,
            isolated_rehearsal,
            opts,
            &current,
            &brand,
            env,
            progress,
        )
        .await?;
        return Ok((report, None));
    }

    if let Some(from_dir) = &opts.from {
        return execute_local_update(
            target,
            &state_dir,
            from_dir,
            &bin_dir,
            explicit_bin_dir,
            isolated_rehearsal,
            opts,
            &current,
            &brand,
            env,
            progress,
        )
        .await;
    }

    // For mutating remote runs, acquire the exclusive self-update lock and recover any
    // interrupted crash journal BEFORE any early-return decisions (`astra-09`).
    let mut notes = Vec::new();
    let _lock = if !opts.check {
        let lock = acquire_update_lock(&state_dir, &bin_dir)?;
        if let Some(recovery_note) = recover_journal_reconciling_daemon(
            &state_dir,
            &bin_dir,
            isolated_rehearsal,
            &brand,
            env,
        )
        .await?
        {
            notes.push(recovery_note);
        }
        Some(lock)
    } else {
        None
    };

    let existing_receipt = InstallReceipt::load_strict(&state_dir)?;

    progress.step("Checking", "Looking for updates...");
    // Strictly read-only discovery for `--check` and remote update metadata.
    let resolved = resolve_releases_url(
        target,
        &bin_dir,
        opts,
        existing_receipt.as_ref(),
        &brand,
        env.rpc,
        &user_agent,
    )
    .await?;
    let releases_url = resolved.releases_url;
    let source_display = releases_url.as_str().trim_end_matches('/').to_string();
    let target_key = env.platform.target_key();
    let default_archive_name = env.platform.archive_name(&brand);

    // Prefer `release.json` (with Ed25519 signature verifier hook), falling back to `version.txt`.
    let release_manifest =
        fetch_release_manifest(&releases_url, env.trusted_keys, &user_agent).await?;
    let (
        latest,
        manifest_target,
        verification_level,
        min_updatable_from,
        manifest_sequence,
        manifest_min_rec_epoch,
        manifest_min_req_epoch,
    ) = if let Some((manifest, level)) = release_manifest {
        let ver = ReleaseVersion::parse(&manifest.version)?;
        // When `release.json` IS present, require an explicit entry for the current target
        // rather than silently falling back to unsigned `SHA256SUMS` (`astra-04`).
        let target_rec = manifest.targets.get(&target_key).cloned().ok_or_else(|| {
            CliError::Io(format!(
                "release.json for v{} has no target entry for `{target_key}`",
                ver.as_str()
            ))
        })?;
        (
            Some(ver),
            Some(target_rec),
            level,
            manifest.min_updatable_from,
            manifest.sequence,
            manifest.min_recommended_shim_epoch,
            manifest.min_required_shim_epoch,
        )
    } else {
        let ver = fetch_remote_version(&releases_url, &user_agent).await?;
        (
            ver,
            None,
            VerificationLevel::Sha256Only,
            None,
            None,
            None,
            None,
        )
    };

    if let Some(min_from_raw) = min_updatable_from.as_deref() {
        let min_from = ReleaseVersion::parse(min_from_raw)?;
        if current < min_from {
            return Err(CliError::Usage(format!(
                "direct self-update from v{} is not supported by this release (requires >= v{}); run the installer script to upgrade",
                current.as_str(),
                min_from.as_str()
            )));
        }
    }

    // Anti-rollback sequence guard when both receipt and `release.json` carry monotonic sequence (`fable-17`).
    if let (Some(prev_seq), Some(next_seq)) = (
        existing_receipt
            .as_ref()
            .and_then(|r| r.current.as_ref())
            .and_then(|c| c.sequence),
        manifest_sequence,
    ) && next_seq < prev_seq
        && !opts.allow_downgrade
        && !opts.check
    {
        return Err(CliError::Usage(format!(
            "refusing release sequence rollback ({next_seq} < installed {prev_seq}); pass `--allow-downgrade` to override"
        )));
    }

    if let Some(req_epoch) = manifest_min_req_epoch
        && req_epoch > agentchat_brand::SHIM_EPOCH
    {
        notes.push(format!(
            "Target release requires MCP shim epoch >= {req_epoch}; open agent sessions will require a restart after updating."
        ));
    } else if let Some(rec_epoch) = manifest_min_rec_epoch
        && rec_epoch > agentchat_brand::SHIM_EPOCH
    {
        notes.push(format!(
            "Target release recommends MCP shim epoch >= {rec_epoch} for full live guidance support."
        ));
    }

    let archive_name = manifest_target
        .as_ref()
        .map_or_else(|| default_archive_name.clone(), |t| t.archive.clone());
    // Strictly validate `archive_name` as a single basename + verify same-origin URL BEFORE any
    // network or filesystem fetch (`fable-05`, `astra-01`, `carbon-10`).
    validate_archive_filename(&archive_name, env.platform)?;
    let archive_url = join_same_origin_release_url(&releases_url, &archive_name)?;

    if let Some(old_origin) = &resolved.origin_changed_from {
        notes.push(format!(
            "Release origin differs from pinned `{old_origin}` (now `{}`).",
            canonical_origin(&releases_url)
        ));
    }

    // Handle missing version metadata honestly (never blindly report `update_available: true`).
    let (status_str, update_available, is_downgrade) = match &latest {
        Some(v) if v > &current => ("update_available", true, false),
        Some(v) if v < &current => ("up_to_date", false, true),
        Some(_) => ("up_to_date", false, false),
        None => {
            let same_as_receipt = check_unknown_version_against_receipt(
                &releases_url,
                &archive_name,
                existing_receipt.as_ref(),
                &user_agent,
            )
            .await;
            if same_as_receipt {
                ("up_to_date", false, false)
            } else {
                notes.push(
                    "Release source did not publish release.json or version.txt; pass `--force` to install anyway."
                        .to_string(),
                );
                ("unknown", false, false)
            }
        }
    };

    if is_downgrade && let Some(v) = &latest {
        notes.push(format!(
            "Remote release v{} is older than installed v{}.",
            v.as_str(),
            current.as_str()
        ));
    }

    if opts.check {
        // Populate read-only expected digest and verification level when metadata is available (`astra-47`).
        let check_sha = if let Some(ref rec) = manifest_target {
            Some(rec.sha256.to_ascii_lowercase())
        } else {
            fetch_optional_sha256sum(&releases_url, &archive_name, &user_agent).await
        };
        let mut report = UpdateReport::new(
            status_str,
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            source_display,
            bin_dir.display().to_string(),
        );
        report.update_available = update_available;
        report.verification_level = if check_sha.is_some() {
            verification_level
        } else {
            VerificationLevel::None
        };
        report.archive = Some(archive_name);
        report.sha256 = check_sha;
        report.notes = notes;
        return Ok((report, None));
    }

    // Enforce anti-downgrade (separate from `--force`!).
    if is_downgrade && !opts.allow_downgrade {
        let target_ver = latest.as_ref().map_or("unknown", ReleaseVersion::as_str);
        return Err(CliError::Usage(format!(
            "refusing downgrade from v{} to v{target_ver} (pass `--allow-downgrade` to install an older version)",
            current.as_str()
        )));
    }

    if !update_available && !opts.force && !(is_downgrade && opts.allow_downgrade) {
        if status_str == "unknown" {
            return Err(CliError::Io(
                "cannot verify whether an update is newer because the release source did not publish release.json or version.txt (pass `--force` to install anyway)".into(),
            ));
        }
        progress.done("Up to date", format!("v{}", current.as_str()));
        let (restarted_services, restart_pending, connected_shims) =
            ensure_daemon_running_when_up_to_date(
                &state_dir,
                &bin_dir,
                current.as_str(),
                opts,
                isolated_rehearsal,
                &brand,
                &mut notes,
                env,
                progress,
            )
            .await;
        progress.step(
            "Clients",
            if opts.apply_clients {
                "Applying harness config updates..."
            } else {
                "Checking harness configs..."
            },
        );
        // Even when binaries are already up to date, run read-only drift check and honor
        // `--apply-clients` without swapping binaries or restarting running services (`fable-21`, `astra-17`).
        let (config_drift, clients_applied, pending_out) = resolve_client_drift(
            &bin_dir,
            env.platform,
            &brand,
            opts.apply_clients,
            &mut notes,
            env.runner,
        )
        .await?;
        let final_status = if !restart_pending.is_empty() {
            "restart_pending"
        } else {
            "up_to_date"
        };
        let mut report = UpdateReport::new(
            final_status,
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            source_display,
            bin_dir.display().to_string(),
        );
        report.archive = Some(archive_name);
        report.restarted_services = restarted_services;
        report.restart_pending = restart_pending;
        report.connected_shims = connected_shims;
        report.clients_applied = clients_applied;
        report.config_drift = config_drift;
        report.notes = notes;
        return Ok((report, pending_out));
    }

    validate_install_dir(&bin_dir, explicit_bin_dir, existing_receipt.as_ref())?;
    let will_restart = !opts.no_restart && !isolated_rehearsal;
    if will_restart {
        check_split_install_supervisor(&bin_dir, env.platform, &brand, env.runner, &state_dir)
            .await?;
    }
    let pre_daemon = preflight_daemon(env.rpc, will_restart, opts.force, &mut notes).await?;

    // Resolve expected SHA-256 (from `release.json` target record or `SHA256SUMS`).
    let (expected_sha, expected_size, expected_bin_shas) = if let Some(rec) = manifest_target {
        (
            rec.sha256.to_ascii_lowercase(),
            (rec.size > 0).then_some(rec.size),
            rec.binaries,
        )
    } else {
        let sums_url = join_same_origin_release_url(&releases_url, "SHA256SUMS")?;
        let sums_bytes = fetch_bytes(&sums_url, MAX_METADATA_BYTES, METADATA_TIMEOUT, &user_agent)
            .await
            .map_err(|e| CliError::Io(format!("download SHA256SUMS from {sums_url}: {e}")))?;
        let sums_text = String::from_utf8(sums_bytes)
            .map_err(|_| CliError::Io("SHA256SUMS is not valid UTF-8".into()))?;
        let sha = lookup_sha256sum(&sums_text, &archive_name).ok_or_else(|| {
            CliError::Io(format!(
                "SHA256SUMS has no entry for release archive `{archive_name}`"
            ))
        })?;
        (sha, None, std::collections::BTreeMap::new())
    };

    let target_ver_label = latest
        .as_ref()
        .map_or_else(|| "latest".to_string(), |v| format!("v{}", v.as_str()));
    let dl_detail = match expected_size {
        Some(sz) => format!("Downloading {target_ver_label} ({})...", format_size(sz)),
        None => format!("Downloading {target_ver_label}..."),
    };
    progress.step("Download", dl_detail);

    let archive_bytes = fetch_bytes(
        &archive_url,
        MAX_ARCHIVE_BYTES,
        DOWNLOAD_TIMEOUT,
        &user_agent,
    )
    .await
    .map_err(|e| CliError::Io(format!("download {archive_name} from {archive_url}: {e}")))?;

    let downloaded_size = u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX);
    let release_row = match &latest {
        Some(v) if v != &current => format!(
            "v{} -> v{} ({})",
            current.as_str(),
            v.as_str(),
            format_size(downloaded_size)
        ),
        Some(v) => format!("v{} ({})", v.as_str(), format_size(downloaded_size)),
        None => format!("{} ({})", source_display, format_size(downloaded_size)),
    };
    progress.done("Release", release_row);

    progress.step("Verify", "Checking SHA-256 and extracting archive...");
    if let Some(want_size) = expected_size
        && u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX) != want_size
    {
        return Err(CliError::Io(format!(
            "archive size mismatch for {archive_name}: expected {want_size} bytes, got {}",
            archive_bytes.len()
        )));
    }

    let actual_sha = sha256_hex(&archive_bytes);
    if actual_sha != expected_sha {
        return Err(CliError::Io(format!(
            "SHA-256 mismatch for {archive_name}: expected {expected_sha}, got {actual_sha}"
        )));
    }

    let mut extracted = extract_release_archive(&archive_bytes, env.platform, &brand)?;
    for (bin_name, bin_bytes) in &extracted {
        if let Some(want_bin_sha) = expected_bin_shas.get(bin_name) {
            let got = sha256_hex(bin_bytes);
            if got != want_bin_sha.to_ascii_lowercase() {
                return Err(CliError::Io(format!(
                    "binary SHA-256 mismatch for `{bin_name}`: expected {want_bin_sha}, got {got}"
                )));
            }
        }
    }
    progress.done("Verified", short_sha256(&actual_sha));
    leave_out_unwanted_tray(
        &mut extracted,
        target,
        &state_dir,
        &bin_dir,
        env.platform,
        &brand,
    );

    // Re-check confinement immediately before touching live binaries (`fable-20`, `astra-27`).
    refuse_if_confined(target, wall_clock_ms())?;

    progress.step(
        "Install",
        format!("Verifying and swapping {} binaries...", extracted.len()),
    );
    let swapped = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &extracted,
        latest.as_ref(),
        Some(&current),
        opts.allow_downgrade,
        env.platform,
        &brand,
        env.fs_ops,
        env.runner,
    )
    .await?;

    let effective_new_version = latest
        .as_ref()
        .or(swapped.observed_version.as_ref())
        .map(|v| v.as_str().to_string());
    let updated_ver = effective_new_version.as_deref().unwrap_or(current.as_str());
    progress.done(
        "Updated",
        format!(
            "v{updated_ver} in {} ({} binaries)",
            bin_dir.display(),
            swapped.installed_binaries.len()
        ),
    );

    if will_restart {
        let verb = if pre_daemon.running {
            "Restarting"
        } else {
            "Starting"
        };
        progress.step(
            "Services",
            format!("{verb} {} and checking health...", brand.bin_daemon),
        );
    }
    let (restarted_services, restart_pending, connected_shims) = finish_post_swap_with_health_gate(
        target,
        &state_dir,
        &bin_dir,
        &swapped,
        effective_new_version.as_deref(),
        opts,
        isolated_rehearsal,
        &pre_daemon,
        &brand,
        &mut notes,
        env,
    )
    .await?;
    if !restarted_services.is_empty() {
        let verb = if pre_daemon.running {
            "Restarted"
        } else {
            "Started"
        };
        progress.done(
            "Services",
            format!("{verb} {}", restarted_services.join(", ")),
        );
    }
    if !restart_pending.is_empty() {
        progress.warn(
            "Pending",
            format!("Restart required for {}", restart_pending.join(", ")),
        );
    }

    // Persist durable fsynced `<state_dir>/install.json` BEFORE removing `update.journal` (`astra-09`).
    let committed_ver = effective_new_version.as_deref().unwrap_or(current.as_str());
    let receipt = build_next_receipt(
        existing_receipt.as_ref(),
        "script",
        &bin_dir,
        resolved
            .server_url
            .as_ref()
            .map(|u| u.as_str().trim_end_matches('/').to_string()),
        Some(source_display.clone()),
        Some(canonical_origin(&releases_url)),
        committed_ver,
        Some(actual_sha.clone()),
        manifest_sequence,
        &swapped,
        current.as_str(),
    );
    receipt.save(&state_dir)?;

    let mut final_journal = swapped.journal.clone();
    final_journal.phase = JournalPhase::Committed;
    let _ = final_journal.write_fsynced(&state_dir);
    UpdateJournal::remove(&state_dir);
    if !isolated_rehearsal && restart_pending.is_empty() {
        retire_stale_pre_migration_snapshot(&target.paths.data_dir(), committed_ver);
    }

    gc_old_quarantines(&bin_dir, &[swapped.tx_id.as_str()], env.fs_ops);
    migrate_legacy_updater_script(
        &bin_dir,
        resolved
            .server_url
            .as_ref()
            .map(|u| u.as_str().trim_end_matches('/')),
        env.platform,
        &brand,
        env.fs_ops,
    );

    progress.step(
        "Clients",
        if opts.apply_clients {
            "Applying harness config updates..."
        } else {
            "Checking harness configs..."
        },
    );
    let (config_drift, clients_applied, pending_clients) = match resolve_client_drift(
        &bin_dir,
        env.platform,
        &brand,
        opts.apply_clients,
        &mut notes,
        env.runner,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            // Binaries are ALREADY committed and verified; surface a clear error without hiding
            // the committed binary upgrade (`astra-17`).
            return Err(CliError::Io(format!(
                "binaries updated to v{}, but `--apply-clients` failed: {err} (re-run `{} update --apply-clients` to retry client config updates)",
                effective_new_version.as_deref().unwrap_or(current.as_str()),
                brand.bin_cli
            )));
        }
    };

    let restart_advisory = build_restart_advisory(&connected_shims, true, &brand);
    let final_status = if !restart_pending.is_empty() {
        "restart_pending"
    } else {
        "updated"
    };

    let mut report = UpdateReport::new(
        final_status,
        current.as_str(),
        effective_new_version,
        source_display,
        bin_dir.display().to_string(),
    );
    report.update_available = update_available;
    report.applied = true;
    report.verification_level = verification_level;
    report.archive = Some(archive_name);
    report.sha256 = Some(actual_sha);
    report.tx_id = Some(swapped.tx_id);
    report.installed_binaries = swapped.installed_binaries;
    report.restarted_services = restarted_services;
    report.restart_pending = restart_pending;
    report.clients_applied = clients_applied;
    report.config_drift = config_drift;
    report.connected_shims = connected_shims;
    report.restart_advisory = restart_advisory;
    report.notes = notes;
    Ok((report, pending_clients))
}

#[allow(
    clippy::too_many_arguments,
    reason = "local update mirrors remote update orchestration with explicit directory and env"
)]
async fn execute_local_update(
    target: &Target,
    state_dir: &Path,
    from_dir: &Path,
    bin_dir: &Path,
    explicit_bin_dir: bool,
    isolated_rehearsal: bool,
    opts: &UpdateOptions,
    current: &ReleaseVersion,
    brand: &Brand,
    env: &UpdateEnv<'_>,
    progress: &UpdateProgress,
) -> Result<(UpdateReport, Option<PendingClientPlan>), CliError> {
    if !from_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "`--from` path is not a directory: {}",
            from_dir.display()
        )));
    }
    let mut notes = Vec::new();
    let _lock = if !opts.check {
        let lock = acquire_update_lock(state_dir, bin_dir)?;
        if let Some(recovery_note) =
            recover_journal_reconciling_daemon(state_dir, bin_dir, isolated_rehearsal, brand, env)
                .await?
        {
            notes.push(recovery_note);
        }
        Some(lock)
    } else {
        None
    };

    let existing_receipt = InstallReceipt::load_strict(state_dir)?;

    let cli_name = format!("{}{}", brand.bin_cli, env.platform.exe_suffix);
    // When running `--from <unpacked_dir> --bin-dir <installed_dir>` (e.g. delegated script
    // upgrade), derive the currently installed version from `existing_receipt` or the installed
    // `<bin_dir>/agentchat --version` instead of blindly comparing against the unpacked CLI's own
    // compiled `RELEASE_VERSION` (`AST-014`).
    let installed_current = resolve_installed_current_version(
        existing_receipt.as_ref(),
        bin_dir,
        from_dir,
        &cli_name,
        current,
        env.runner,
    )
    .await;
    let current = &installed_current;

    let latest = match fs::read_to_string(from_dir.join("version.txt")) {
        Ok(raw) if !raw.trim().is_empty() => Some(ReleaseVersion::parse(&raw)?),
        _ => None,
    };

    let allowed = env.platform.allowed_binaries(brand);
    let mut found = Vec::new();
    for name in &allowed {
        let candidate = from_dir.join(name);
        if candidate.exists() {
            let meta = fs::symlink_metadata(&candidate)
                .map_err(|e| CliError::Io(format!("inspect {}: {e}", candidate.display())))?;
            if meta.file_type().is_symlink() {
                return Err(CliError::Io(format!(
                    "refusing symlink in local update folder: {}",
                    candidate.display()
                )));
            }
            if meta.is_file() {
                let bytes = fs::read(&candidate)
                    .map_err(|e| CliError::Io(format!("read {}: {e}", candidate.display())))?;
                found.push((name.clone(), bytes));
            }
        }
    }

    if !found.iter().any(|(name, _)| name == &cli_name) {
        return Err(CliError::Io(format!(
            "`{cli_name}` not found in local directory {}",
            from_dir.display()
        )));
    }

    // Require a coherent binary set when updating over an existing multi-binary install unless
    // `--force` is explicitly passed (`astra-59`).
    if !opts.check && !opts.force {
        for req in env.platform.required_archive_binaries(brand) {
            if bin_dir.join(&req).is_file() && !found.iter().any(|(n, _)| n == &req) {
                return Err(CliError::Usage(format!(
                    "local directory {} is missing `{req}`, which is already installed in {} (provide the complete binary set or pass `--force`)",
                    from_dir.display(),
                    bin_dir.display()
                )));
            }
        }
    }

    let mut verified_sha = None;
    let mut verification_level = VerificationLevel::LocalUnsigned;
    let sums_path = from_dir.join("SHA256SUMS");
    if sums_path.is_file() {
        let sums_text = fs::read_to_string(&sums_path)
            .map_err(|e| CliError::Io(format!("read {}: {e}", sums_path.display())))?;
        for (name, bytes) in &found {
            let want = lookup_sha256sum(&sums_text, name).ok_or_else(|| {
                CliError::Io(format!(
                    "SHA256SUMS in {} is missing an entry for `{name}`",
                    from_dir.display()
                ))
            })?;
            let got = sha256_hex(bytes);
            if got != want {
                return Err(CliError::Io(format!(
                    "SHA-256 mismatch for local binary `{name}`: expected {want}, got {got}"
                )));
            }
            if name == &cli_name {
                verified_sha = Some(got);
            }
        }
        verification_level = VerificationLevel::LocalSha256;
    }

    leave_out_unwanted_tray(&mut found, target, state_dir, bin_dir, env.platform, brand);

    let (status_str, update_available, is_downgrade) = match &latest {
        Some(v) if v > current => ("update_available", true, false),
        Some(v) if v < current => ("up_to_date", false, true),
        Some(_) => ("up_to_date", false, false),
        None => ("unknown", false, false),
    };

    if opts.check {
        let mut report = UpdateReport::new(
            status_str,
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            from_dir.display().to_string(),
            bin_dir.display().to_string(),
        );
        report.update_available = update_available;
        report.verification_level = verification_level;
        report.sha256 = verified_sha;
        return Ok((report, None));
    }

    if is_downgrade && !opts.allow_downgrade {
        let target_ver = latest.as_ref().map_or("unknown", ReleaseVersion::as_str);
        return Err(CliError::Usage(format!(
            "refusing downgrade from v{} to v{target_ver} (pass `--allow-downgrade` to install an older version)",
            current.as_str()
        )));
    }
    if !update_available && !opts.force && !(is_downgrade && opts.allow_downgrade) {
        if status_str == "unknown" {
            return Err(CliError::Io(
                "local update folder has no version.txt (pass `--force` to install anyway)".into(),
            ));
        }
        progress.done("Up to date", format!("v{}", current.as_str()));
        let (restarted_services, restart_pending, connected_shims) =
            ensure_daemon_running_when_up_to_date(
                state_dir,
                bin_dir,
                current.as_str(),
                opts,
                isolated_rehearsal,
                brand,
                &mut notes,
                env,
                progress,
            )
            .await;
        progress.step(
            "Clients",
            if opts.apply_clients {
                "Applying harness config updates..."
            } else {
                "Checking harness configs..."
            },
        );
        let (config_drift, clients_applied, pending_out) = resolve_client_drift(
            bin_dir,
            env.platform,
            brand,
            opts.apply_clients,
            &mut notes,
            env.runner,
        )
        .await?;
        let final_status = if !restart_pending.is_empty() {
            "restart_pending"
        } else {
            "up_to_date"
        };
        let mut report = UpdateReport::new(
            final_status,
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            from_dir.display().to_string(),
            bin_dir.display().to_string(),
        );
        report.verification_level = verification_level;
        report.sha256 = verified_sha;
        report.restarted_services = restarted_services;
        report.restart_pending = restart_pending;
        report.connected_shims = connected_shims;
        report.clients_applied = clients_applied;
        report.config_drift = config_drift;
        report.notes = notes;
        return Ok((report, pending_out));
    }

    validate_install_dir(bin_dir, explicit_bin_dir, existing_receipt.as_ref())?;
    let daemon_exe = format!("{}{}", brand.bin_daemon, env.platform.exe_suffix);
    let swapping_daemon = found.iter().any(|(n, _)| n == &daemon_exe);
    let will_restart = !opts.no_restart && !isolated_rehearsal && swapping_daemon;
    if will_restart {
        check_split_install_supervisor(bin_dir, env.platform, brand, env.runner, state_dir).await?;
    }
    let pre_daemon = preflight_daemon(env.rpc, will_restart, opts.force, &mut notes).await?;

    refuse_if_confined(target, wall_clock_ms())?;

    progress.step("Install", format!("Swapping {} binaries...", found.len()));
    let swapped = stage_verify_and_swap(
        state_dir,
        bin_dir,
        &found,
        latest.as_ref(),
        Some(current),
        opts.allow_downgrade,
        env.platform,
        brand,
        env.fs_ops,
        env.runner,
    )
    .await?;

    let effective_new_version = latest
        .as_ref()
        .or(swapped.observed_version.as_ref())
        .map(|v| v.as_str().to_string());
    let updated_ver = effective_new_version.as_deref().unwrap_or(current.as_str());
    progress.done(
        "Updated",
        format!(
            "v{updated_ver} in {} ({} binaries)",
            bin_dir.display(),
            swapped.installed_binaries.len()
        ),
    );

    if will_restart {
        let verb = if pre_daemon.running {
            "Restarting"
        } else {
            "Starting"
        };
        progress.step(
            "Services",
            format!("{verb} {} and checking health...", brand.bin_daemon),
        );
    }
    let (restarted_services, restart_pending, connected_shims) = finish_post_swap_with_health_gate(
        target,
        state_dir,
        bin_dir,
        &swapped,
        effective_new_version.as_deref(),
        opts,
        isolated_rehearsal,
        &pre_daemon,
        brand,
        &mut notes,
        env,
    )
    .await?;
    if !restarted_services.is_empty() {
        let verb = if pre_daemon.running {
            "Restarted"
        } else {
            "Started"
        };
        progress.done(
            "Services",
            format!("{verb} {}", restarted_services.join(", ")),
        );
    }
    if !restart_pending.is_empty() {
        progress.warn(
            "Pending",
            format!("Restart required for {}", restart_pending.join(", ")),
        );
    }

    let committed_ver = effective_new_version.as_deref().unwrap_or(current.as_str());
    let receipt = build_next_receipt(
        existing_receipt.as_ref(),
        "local",
        bin_dir,
        existing_receipt.as_ref().and_then(|r| r.server_url.clone()),
        existing_receipt
            .as_ref()
            .and_then(|r| r.releases_url.clone()),
        existing_receipt
            .as_ref()
            .and_then(|r| r.releases_origin.clone()),
        committed_ver,
        verified_sha.clone(),
        None,
        &swapped,
        current.as_str(),
    );
    receipt.save(state_dir)?;

    let mut final_journal = swapped.journal.clone();
    final_journal.phase = JournalPhase::Committed;
    let _ = final_journal.write_fsynced(state_dir);
    UpdateJournal::remove(state_dir);
    if !isolated_rehearsal && restart_pending.is_empty() {
        retire_stale_pre_migration_snapshot(&target.paths.data_dir(), committed_ver);
    }

    gc_old_quarantines(bin_dir, &[swapped.tx_id.as_str()], env.fs_ops);

    progress.step(
        "Clients",
        if opts.apply_clients {
            "Applying harness config updates..."
        } else {
            "Checking harness configs..."
        },
    );
    let (config_drift, clients_applied, pending_clients) = match resolve_client_drift(
        bin_dir,
        env.platform,
        brand,
        opts.apply_clients,
        &mut notes,
        env.runner,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            return Err(CliError::Io(format!(
                "binaries updated to v{}, but `--apply-clients` failed: {err} (re-run `{} update --apply-clients` to retry client config updates)",
                effective_new_version.as_deref().unwrap_or(current.as_str()),
                brand.bin_cli
            )));
        }
    };

    let restart_advisory = build_restart_advisory(&connected_shims, true, brand);
    let final_status = if !restart_pending.is_empty() {
        "restart_pending"
    } else {
        "updated"
    };

    let mut report = UpdateReport::new(
        final_status,
        current.as_str(),
        effective_new_version,
        from_dir.display().to_string(),
        bin_dir.display().to_string(),
    );
    report.update_available = update_available;
    report.applied = true;
    report.verification_level = verification_level;
    report.sha256 = verified_sha;
    report.tx_id = Some(swapped.tx_id);
    report.installed_binaries = swapped.installed_binaries;
    report.restarted_services = restarted_services;
    report.restart_pending = restart_pending;
    report.clients_applied = clients_applied;
    report.config_drift = config_drift;
    report.connected_shims = connected_shims;
    report.restart_advisory = restart_advisory;
    report.notes = notes;
    Ok((report, pending_clients))
}

#[allow(
    clippy::too_many_arguments,
    reason = "rollback requires target, effective state/bin dirs, options, and env"
)]
async fn execute_rollback(
    target: &Target,
    state_dir: &Path,
    bin_dir: &Path,
    explicit_bin_dir: bool,
    isolated_rehearsal: bool,
    opts: &UpdateOptions,
    current: &ReleaseVersion,
    brand: &Brand,
    env: &UpdateEnv<'_>,
    progress: &UpdateProgress,
) -> Result<UpdateReport, CliError> {
    let _lock = acquire_update_lock(state_dir, bin_dir)?;
    let mut notes = Vec::new();
    if let Some(recovery_note) =
        recover_journal_reconciling_daemon(state_dir, bin_dir, isolated_rehearsal, brand, env)
            .await?
    {
        notes.push(recovery_note);
    }
    let receipt = InstallReceipt::load_strict(state_dir)?.ok_or_else(|| {
        CliError::Usage("no install.json receipt found; nothing to roll back to".into())
    })?;
    validate_install_dir(bin_dir, explicit_bin_dir, Some(&receipt))?;

    let previous = receipt.previous.clone().ok_or_else(|| {
        CliError::Usage(
            "install.json has no previous update snapshot available for `--rollback`".into(),
        )
    })?;
    let prev_quarantine = PathBuf::from(&previous.quarantine_dir);
    // Preflight that all previous backup binaries exist BEFORE stopping the healthy current
    // daemon (`AST-053`).
    preflight_explicit_rollback_backups(bin_dir, &prev_quarantine, &previous.binaries, env.fs_ops)?;

    let will_restart = !opts.no_restart && !isolated_rehearsal;
    if will_restart {
        check_split_install_supervisor(bin_dir, env.platform, brand, env.runner, state_dir).await?;
    }
    let pre_daemon = preflight_daemon(env.rpc, will_restart, opts.force, &mut notes).await?;
    refuse_if_confined(target, wall_clock_ms())?;

    let rolling_back_from = receipt
        .current
        .as_ref()
        .map(|c| c.version.as_str())
        .unwrap_or(current.as_str());
    let daemon_lock = state_dir.join("daemon.lock");

    // Stop daemon cleanly BEFORE restoring any pre-migration SQLite snapshot so the database is
    // quiesced (`fable-04`, `astra-11`, `carbon-05`). Skip CLI DB restore completely when
    // `!will_restart` (`--no-restart` or `isolated_rehearsal`) so a live daemon's DB is never
    // swapped underneath it (`FABLE-01`, `AST-007`, `OPUS-04`).
    let stopped_for_rollback = will_restart && pre_daemon.running;
    if stopped_for_rollback {
        stop_daemon_gracefully_with_lock(
            bin_dir,
            env.platform,
            brand,
            env.runner,
            env.rpc,
            Some(&daemon_lock),
        )
        .await;
    }
    if will_restart
        && let Err(err) = restore_pre_migration_db_if_needed(
            &target.paths.data_dir(),
            Some(rolling_back_from),
            &mut notes,
        )
    {
        if stopped_for_rollback {
            let _ = restart_services_with_lock(
                bin_dir,
                env.platform,
                brand,
                &receipt.binaries,
                &pre_daemon,
                &mut notes,
                env.runner,
                env.rpc,
                Some(&daemon_lock),
            )
            .await;
        }
        return Err(err);
    }

    progress.step(
        "Rollback",
        format!("Restoring v{} binaries...", previous.version),
    );
    let (rollback_tx_id, displaced_dir, restored_binaries, mut rb_journal) =
        match apply_explicit_rollback(
            state_dir,
            bin_dir,
            &prev_quarantine,
            &previous.binaries,
            &receipt.binaries,
            env.fs_ops,
        ) {
            Ok(res) => res,
            Err(err) => {
                if stopped_for_rollback {
                    let _ = restart_services_with_lock(
                        bin_dir,
                        env.platform,
                        brand,
                        &receipt.binaries,
                        &pre_daemon,
                        &mut notes,
                        env.runner,
                        env.rpc,
                        Some(&daemon_lock),
                    )
                    .await;
                }
                return Err(err);
            }
        };
    progress.done(
        "Rolled back",
        format!(
            "v{} -> v{} in {}",
            rolling_back_from,
            previous.version,
            bin_dir.display()
        ),
    );

    let mut restarted_services = Vec::new();
    let mut restart_pending = Vec::new();
    let mut connected_shims = merge_observed_shims(&pre_daemon.connected_shims, &[]);
    if !will_restart {
        if opts.no_restart {
            notes.push("Skipped service restart (`--no-restart`).".to_string());
        }
        if pre_daemon.running {
            restart_pending.push(brand.bin_daemon.to_string());
        }
    } else {
        progress.step(
            "Services",
            format!("Restarting {} and checking health...", brand.bin_daemon),
        );
        let restart_res = restart_services_with_lock(
            bin_dir,
            env.platform,
            brand,
            &restored_binaries,
            &pre_daemon,
            &mut notes,
            env.runner,
            env.rpc,
            Some(&daemon_lock),
        )
        .await;
        restarted_services = restart_res.restarted;
        restart_pending = restart_res.restart_pending;
        if restarted_services.iter().any(|s| s == brand.bin_daemon) {
            let gate = verify_daemon_health_gate(
                env.rpc,
                Some(&previous.version),
                pre_daemon.boot_id.as_deref(),
                env.health_gate_timeout,
                env.health_gate_poll,
            )
            .await;
            if gate.healthy {
                connected_shims =
                    merge_observed_shims(&pre_daemon.connected_shims, &gate.connected_shims);
                if gate.restart_pending {
                    restart_pending.push(brand.bin_daemon.to_string());
                    if let Some(detail) = gate.detail {
                        notes.push(detail);
                    }
                }
            } else {
                // Persist receipt for the swapped-back binaries and retire the `Verifying`
                // rollback journal cleanly so a subsequent run never destroys quarantine backups
                // (`FABLE-04`, `AST-009`), while STILL returning an error (`astra-10`, `astra-61`).
                let mut failed_receipt = receipt.clone();
                failed_receipt.current = Some(InstalledReleaseMeta {
                    version: previous.version.clone(),
                    archive_sha256: None,
                    tx_id: Some(rollback_tx_id.clone()),
                    sequence: None,
                });
                failed_receipt.previous = Some(PreviousInstallMeta {
                    version: rolling_back_from.to_string(),
                    tx_id: rollback_tx_id,
                    quarantine_dir: displaced_dir.display().to_string(),
                    binaries: receipt.binaries.clone(),
                });
                failed_receipt.installed_at_ms = wall_clock_ms();
                failed_receipt.binaries = restored_binaries;
                let _ = failed_receipt.save(state_dir);
                rb_journal.phase = JournalPhase::Committed;
                let _ = rb_journal.write_fsynced(state_dir);
                UpdateJournal::remove(state_dir);
                return Err(CliError::Daemon(format!(
                    "rolled back binaries to v{}, but restored daemon failed health check: {}",
                    previous.version,
                    gate.detail.unwrap_or_else(|| "unknown".into())
                )));
            }
        }
    }

    let mut updated_receipt = receipt.clone();
    updated_receipt.current = Some(InstalledReleaseMeta {
        version: previous.version.clone(),
        archive_sha256: None,
        tx_id: Some(rollback_tx_id.clone()),
        sequence: None,
    });
    updated_receipt.previous = Some(PreviousInstallMeta {
        version: rolling_back_from.to_string(),
        tx_id: rollback_tx_id.clone(),
        quarantine_dir: displaced_dir.display().to_string(),
        binaries: receipt.binaries.clone(),
    });
    updated_receipt.installed_at_ms = wall_clock_ms();
    updated_receipt.binaries = restored_binaries.clone();
    updated_receipt.save(state_dir)?;

    rb_journal.phase = JournalPhase::Committed;
    let _ = rb_journal.write_fsynced(state_dir);
    UpdateJournal::remove(state_dir);

    let restart_advisory = build_restart_advisory(&connected_shims, true, brand);
    let final_status = if !restart_pending.is_empty() {
        "restart_pending"
    } else {
        "rolled_back"
    };

    let mut report = UpdateReport::new(
        final_status,
        current.as_str(),
        Some(previous.version),
        prev_quarantine.display().to_string(),
        bin_dir.display().to_string(),
    );
    report.applied = true;
    report.tx_id = Some(rollback_tx_id);
    report.installed_binaries = restored_binaries;
    report.restarted_services = restarted_services;
    report.restart_pending = restart_pending;
    report.connected_shims = connected_shims;
    report.restart_advisory = restart_advisory;
    report.notes = notes;
    Ok(report)
}

#[allow(
    clippy::too_many_arguments,
    reason = "up-to-date daemon ensure shares update env, paths, and progress reporter"
)]
async fn ensure_daemon_running_when_up_to_date(
    state_dir: &Path,
    bin_dir: &Path,
    expected_version: &str,
    opts: &UpdateOptions,
    isolated_rehearsal: bool,
    brand: &Brand,
    notes: &mut Vec<String>,
    env: &UpdateEnv<'_>,
    progress: &UpdateProgress,
) -> (Vec<String>, Vec<String>, Vec<report::ConnectedShimReport>) {
    if opts.no_restart || isolated_rehearsal {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    // Already running: never disrupt an active daemon when binaries are already up to date.
    if !matches!(env.rpc.status().await, Err(RpcError::Unavailable(_))) {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let daemon_exe = format!("{}{}", brand.bin_daemon, env.platform.exe_suffix);
    if !bin_dir.join(&daemon_exe).is_file() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    if daemon_disabled(state_dir) {
        notes.push(format!(
            "Skipped starting {} because {} exists.",
            brand.bin_daemon,
            state_dir.join("daemon.disabled").display()
        ));
        return (Vec::new(), Vec::new(), Vec::new());
    }
    if let Err(err) =
        check_split_install_supervisor(bin_dir, env.platform, brand, env.runner, state_dir).await
    {
        notes.push(err.to_string());
        let pending = vec![brand.bin_daemon.to_string()];
        progress.warn(
            "Pending",
            format!("Restart required for {}", pending.join(", ")),
        );
        return (Vec::new(), pending, Vec::new());
    }

    progress.step(
        "Services",
        format!("Starting {} and checking health...", brand.bin_daemon),
    );
    let daemon_lock = state_dir.join("daemon.lock");
    let start_res = restart_services_with_lock(
        bin_dir,
        env.platform,
        brand,
        &[daemon_exe],
        &PreUpdateDaemonState::default(),
        notes,
        env.runner,
        env.rpc,
        Some(&daemon_lock),
    )
    .await;

    if !start_res.restarted.iter().any(|s| s == brand.bin_daemon) {
        if !start_res.restart_pending.is_empty() {
            progress.warn(
                "Pending",
                format!(
                    "Restart required for {}",
                    start_res.restart_pending.join(", ")
                ),
            );
        }
        return (start_res.restarted, start_res.restart_pending, Vec::new());
    }

    let gate = verify_daemon_health_gate(
        env.rpc,
        Some(expected_version),
        None,
        env.health_gate_timeout,
        env.health_gate_poll,
    )
    .await;
    if gate.healthy {
        let mut pending = start_res.restart_pending;
        if gate.restart_pending {
            pending.push(brand.bin_daemon.to_string());
            if let Some(detail) = gate.detail {
                notes.push(detail);
            }
        }
        progress.done(
            "Services",
            format!("Started {}", start_res.restarted.join(", ")),
        );
        if !pending.is_empty() {
            progress.warn(
                "Pending",
                format!("Restart required for {}", pending.join(", ")),
            );
        }
        (start_res.restarted, pending, gate.connected_shims)
    } else {
        let reason = gate
            .detail
            .unwrap_or_else(|| "daemon failed post-start health check".into());
        notes.push(format!(
            "Started {} but health check failed: {reason}",
            brand.bin_daemon
        ));
        let mut pending = start_res.restart_pending;
        if !pending.iter().any(|s| s == brand.bin_daemon) {
            pending.push(brand.bin_daemon.to_string());
        }
        progress.warn(
            "Pending",
            format!("Restart required for {}", pending.join(", ")),
        );
        (Vec::new(), pending, Vec::new())
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "post-swap restart + health gate needs transaction state to perform automatic rollback"
)]
async fn finish_post_swap_with_health_gate(
    target: &Target,
    state_dir: &Path,
    bin_dir: &Path,
    swapped: &swap::SwappedTransaction,
    expected_version: Option<&str>,
    opts: &UpdateOptions,
    isolated_rehearsal: bool,
    pre_daemon: &PreUpdateDaemonState,
    brand: &Brand,
    notes: &mut Vec<String>,
    env: &UpdateEnv<'_>,
) -> Result<(Vec<String>, Vec<String>, Vec<report::ConnectedShimReport>), CliError> {
    let daemon_exe = format!("{}{}", brand.bin_daemon, env.platform.exe_suffix);
    let swapped_daemon = swapped.installed_binaries.iter().any(|b| b == &daemon_exe);
    let stale_pre_shims = merge_observed_shims(&pre_daemon.connected_shims, &[]);

    if isolated_rehearsal {
        notes.push(
            "Isolated `--bin-dir` update: skipped restarting the live daemon and kept live install state untouched."
                .to_string(),
        );
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }

    if opts.no_restart {
        notes.push("Skipped service restart (`--no-restart`).".to_string());
        let mut pending = Vec::new();
        if swapped_daemon && pre_daemon.running {
            pending.push(brand.bin_daemon.to_string());
        }
        return Ok((Vec::new(), pending, stale_pre_shims));
    }

    // Re-check confinement immediately before stopping the running daemon; if a confined peer
    // turn started during download/swap, defer restart cleanly instead of tearing down an active
    // confined turn (`fable-20`, `astra-27`).
    if swapped_daemon && pre_daemon.running && refuse_if_confined(target, wall_clock_ms()).is_err()
    {
        notes.push(
            "Deferred daemon restart because a confined peer turn became active during the update; restart `agentchatd` once the turn finishes."
                .to_string(),
        );
        return Ok((
            Vec::new(),
            vec![brand.bin_daemon.to_string()],
            stale_pre_shims,
        ));
    }

    let daemon_lock = state_dir.join("daemon.lock");
    let restart_res = restart_services_with_lock(
        bin_dir,
        env.platform,
        brand,
        &swapped.installed_binaries,
        pre_daemon,
        notes,
        env.runner,
        env.rpc,
        Some(&daemon_lock),
    )
    .await;

    if !restart_res.restarted.iter().any(|s| s == brand.bin_daemon) {
        return Ok((
            restart_res.restarted,
            restart_res.restart_pending,
            stale_pre_shims,
        ));
    }

    let gate = verify_daemon_health_gate(
        env.rpc,
        expected_version,
        pre_daemon.boot_id.as_deref(),
        env.health_gate_timeout,
        env.health_gate_poll,
    )
    .await;

    if gate.healthy {
        let mut pending = restart_res.restart_pending;
        if gate.restart_pending {
            pending.push(brand.bin_daemon.to_string());
            if let Some(detail) = gate.detail {
                notes.push(detail);
            }
        }
        let merged_shims = merge_observed_shims(&pre_daemon.connected_shims, &gate.connected_shims);
        return Ok((restart_res.restarted, pending, merged_shims));
    }

    // Automatic binary + DB-snapshot rollback on post-restart health-gate failure (`fable-04`,
    // `astra-11`, `astra-61`, `carbon-05`)!
    let mut rb_journal = swapped.journal.clone();
    rb_journal.phase = JournalPhase::RollingBack;
    let _ = rb_journal.write_fsynced(state_dir);

    stop_daemon_gracefully_with_lock(
        bin_dir,
        env.platform,
        brand,
        env.runner,
        env.rpc,
        Some(&daemon_lock),
    )
    .await;
    let mut rb_notes = Vec::new();
    let rolling_back_from = swapped
        .journal
        .target_version
        .as_deref()
        .or(expected_version);
    let db_restore_res = restore_pre_migration_db_if_needed(
        &target.paths.data_dir(),
        rolling_back_from,
        &mut rb_notes,
    );

    let rollback_result = rollback_journaled_binaries(&rb_journal, env.fs_ops);

    let mut recovery_health_err: Option<String> = None;
    if rollback_result.is_ok() && pre_daemon.running {
        let rb_restart = restart_services_with_lock(
            bin_dir,
            env.platform,
            brand,
            &swapped.moved_to_quarantine,
            pre_daemon,
            &mut rb_notes,
            env.runner,
            env.rpc,
            Some(&daemon_lock),
        )
        .await;
        if rb_restart.restarted.iter().any(|s| s == brand.bin_daemon) {
            let prev_ver = swapped.journal.previous_version.as_deref();
            let prev_gate = verify_daemon_health_gate(
                env.rpc,
                prev_ver,
                None,
                env.health_gate_timeout,
                env.health_gate_poll,
            )
            .await;
            if !prev_gate.healthy {
                recovery_health_err = Some(
                    prev_gate
                        .detail
                        .unwrap_or_else(|| "restored daemon did not become healthy".into()),
                );
            }
        }
    }

    // ONLY remove journal if binary rollback succeeded without errors (`astra-07`, `astra-61`).
    if rollback_result.is_ok() && db_restore_res.is_ok() {
        UpdateJournal::remove(state_dir);
    }

    let reason = gate
        .detail
        .unwrap_or_else(|| "daemon failed post-restart health check".into());
    match (rollback_result, db_restore_res, recovery_health_err) {
        (Ok(()), Ok(_), None) => Err(CliError::Daemon(format!(
            "updated daemon failed post-restart health gate ({reason}); previous binaries were automatically rolled back"
        ))),
        (Ok(()), Ok(_), Some(rec_err)) => Err(CliError::Daemon(format!(
            "updated daemon failed post-restart health gate ({reason}); previous binaries were restored, but restored daemon health check failed: {rec_err}"
        ))),
        (Err(rb_err), _, _) => Err(CliError::Daemon(format!(
            "updated daemon failed post-restart health gate ({reason}); automatic rollback also failed (journal preserved): {rb_err}"
        ))),
        (Ok(()), Err(db_err), _) => Err(CliError::Daemon(format!(
            "updated daemon failed post-restart health gate ({reason}); binary rollback ran but DB snapshot restore failed (journal preserved): {db_err}"
        ))),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "builds the complete install.json receipt from update transaction fields"
)]
fn build_next_receipt(
    existing: Option<&InstallReceipt>,
    channel: &str,
    bin_dir: &Path,
    server_url: Option<String>,
    releases_url: Option<String>,
    releases_origin: Option<String>,
    new_version: &str,
    archive_sha256: Option<String>,
    sequence: Option<u64>,
    swapped: &swap::SwappedTransaction,
    previous_version: &str,
) -> InstallReceipt {
    let previous = if swapped.moved_to_quarantine.is_empty() {
        existing.and_then(|r| r.previous.clone())
    } else {
        Some(PreviousInstallMeta {
            version: existing
                .and_then(|r| r.current.as_ref().map(|c| c.version.clone()))
                .unwrap_or_else(|| previous_version.to_string()),
            tx_id: swapped.tx_id.clone(),
            quarantine_dir: swapped.quarantine_dir.display().to_string(),
            binaries: swapped.moved_to_quarantine.clone(),
        })
    };

    InstallReceipt {
        receipt_version: 1,
        channel: existing
            .map(|r| r.channel.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| channel.to_string()),
        bin_dir: bin_dir.display().to_string(),
        server_url: server_url.or_else(|| existing.and_then(|r| r.server_url.clone())),
        releases_url: releases_url.or_else(|| existing.and_then(|r| r.releases_url.clone())),
        releases_origin: releases_origin
            .or_else(|| existing.and_then(|r| r.releases_origin.clone())),
        current: Some(InstalledReleaseMeta {
            version: new_version.to_string(),
            archive_sha256,
            tx_id: Some(swapped.tx_id.clone()),
            sequence,
        }),
        previous,
        installed_at_ms: wall_clock_ms(),
        binaries: swapped.installed_binaries.clone(),
    }
}

async fn fetch_optional_sha256sum(
    releases_url: &url::Url,
    archive_name: &str,
    user_agent: &str,
) -> Option<String> {
    let sums_url = join_same_origin_release_url(releases_url, "SHA256SUMS").ok()?;
    let bytes =
        fetch::fetch_bytes_optional(&sums_url, MAX_METADATA_BYTES, METADATA_TIMEOUT, user_agent)
            .await
            .ok()??;
    let text = String::from_utf8(bytes).ok()?;
    lookup_sha256sum(&text, archive_name)
}

async fn check_unknown_version_against_receipt(
    releases_url: &url::Url,
    archive_name: &str,
    receipt: Option<&InstallReceipt>,
    user_agent: &str,
) -> bool {
    let Some(recorded_sha) = receipt
        .and_then(|r| r.current.as_ref())
        .and_then(|c| c.archive_sha256.as_deref())
    else {
        return false;
    };
    fetch_optional_sha256sum(releases_url, archive_name, user_agent)
        .await
        .is_some_and(|sha| sha == recorded_sha)
}

/// Reconciles an uncommitted `Verifying` journal with any running daemon before rolling back
/// binaries on disk (`AST-011`): stops the running daemon cleanly if it is already executing
/// `journal.target_version` so disk binaries and the live process never diverge.
async fn recover_journal_reconciling_daemon(
    state_dir: &Path,
    bin_dir: &Path,
    isolated_rehearsal: bool,
    brand: &Brand,
    env: &UpdateEnv<'_>,
) -> Result<Option<String>, CliError> {
    if !isolated_rehearsal
        && let Some(verifying) = pending_verifying_journal(state_dir)
        && let Ok(status) = env.rpc.status().await
        && status.get("running").and_then(serde_json::Value::as_bool) == Some(true)
    {
        let running_ver = status
            .get("daemon_version")
            .and_then(serde_json::Value::as_str)
            .and_then(|v| ReleaseVersion::parse(v).ok());
        let target_ver = verifying
            .target_version
            .as_deref()
            .and_then(|v| ReleaseVersion::parse(v).ok());
        if running_ver.is_some() && running_ver == target_ver {
            let daemon_lock = state_dir.join("daemon.lock");
            stop_daemon_gracefully_with_lock(
                bin_dir,
                env.platform,
                brand,
                env.runner,
                env.rpc,
                Some(&daemon_lock),
            )
            .await;
        }
    }
    recover_interrupted_journal(state_dir, env.fs_ops)
}

/// Derives the currently installed version in `bin_dir` for `--from` local updates (`AST-014`):
/// prefers `existing_receipt.current.version`, otherwise probes `<bin_dir>/<cli> --version` when
/// running from a different staging/unpack directory, falling back to `fallback_current`.
async fn resolve_installed_current_version(
    existing_receipt: Option<&InstallReceipt>,
    bin_dir: &Path,
    from_dir: &Path,
    cli_name: &str,
    fallback_current: &ReleaseVersion,
    runner: &dyn CommandRunner,
) -> ReleaseVersion {
    if let Some(ver) = existing_receipt
        .and_then(|r| r.current.as_ref())
        .and_then(|c| ReleaseVersion::parse(&c.version).ok())
    {
        return ver;
    }
    if canonicalize_install_path(from_dir) != canonicalize_install_path(bin_dir) {
        let installed_cli = bin_dir.join(cli_name);
        if installed_cli.is_file() {
            let installed_str = installed_cli.to_string_lossy().into_owned();
            let out = runner
                .run(&installed_str, &["--version"], None, SMOKE_CHECK_TIMEOUT)
                .await;
            if out.available
                && out.success
                && let Ok(ver) = parse_smoke_version(cli_name, &out.stdout)
            {
                return ver;
            }
        }
    }
    fallback_current.clone()
}

/// Isolates receipt, journal, and lock state to `<bin_dir>/.agentchat-state` when `--bin-dir`
/// explicitly targets a different installation than the live state directory, preventing rehearsal
/// runs from overwriting live `install.json` or marking live MCP shims stale (`fable-18`,
/// `astra-51`, `FABLE-02`, `AST-012`, `OPUS-02`).
fn resolve_effective_state_dir(
    live_state_dir: &Path,
    bin_dir: &Path,
    explicit_bin_dir: bool,
) -> Result<(PathBuf, bool), CliError> {
    if !explicit_bin_dir {
        return Ok((live_state_dir.to_path_buf(), false));
    }
    let canon_bin = canonicalize_install_path(bin_dir);
    if let Ok(Some(live_receipt)) = InstallReceipt::load_strict(live_state_dir)
        && !live_receipt.bin_dir.is_empty()
    {
        let receipt_bin = canonicalize_install_path(Path::new(&live_receipt.bin_dir));
        if receipt_bin == canon_bin {
            return Ok((live_state_dir.to_path_buf(), false));
        }
        return Ok((bin_dir.join(".agentchat-state"), true));
    }
    let shares_parent = live_state_dir
        .parent()
        .zip(bin_dir.parent())
        .is_some_and(|(a, b)| canonicalize_install_path(a) == canonicalize_install_path(b));
    let live_has_daemon_state = live_state_dir.join("ipc.cookie").is_file()
        || live_state_dir.join("daemon.endpoint").is_file();
    if !shares_parent
        && live_has_daemon_state
        && let Ok(default_bin) = default_install_bin_dir()
        && canonicalize_install_path(&default_bin) != canon_bin
    {
        return Ok((bin_dir.join(".agentchat-state"), true));
    }
    Ok((live_state_dir.to_path_buf(), false))
}

#[derive(Deserialize)]
struct PreMigrationSnapshotMeta {
    snapshot_file: String,
    from_version: u32,
    to_version: u32,
    #[serde(default)]
    created_by_release: Option<String>,
}

/// Reads SQLite `PRAGMA user_version` directly from the 100-byte database file header (big-endian
/// `u32` at bytes `60..64` after `"SQLite format 3\0"`), keeping `agentchat-cli` Rule-A9 clean
/// without depending on `agentchat-store` (`FABLE-01`, `AST-007`, `OPUS-04`).
fn read_sqlite_user_version(db_path: &Path) -> Result<Option<u32>, CliError> {
    use std::io::Read as _;
    let mut file = match fs::File::open(db_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CliError::Io(format!(
                "read SQLite header {}: {err}",
                db_path.display()
            )));
        }
    };
    let mut header = [0u8; 64];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = file
            .read(&mut header[read_total..])
            .map_err(|e| CliError::Io(format!("read SQLite header {}: {e}", db_path.display())))?;
        if n == 0 {
            return Ok(None);
        }
        read_total += n;
    }
    if &header[..16] != b"SQLite format 3\0" {
        return Ok(None);
    }
    Ok(Some(u32::from_be_bytes([
        header[60], header[61], header[62], header[63],
    ])))
}

/// Retires an outdated `store.snapshot.json` once a *subsequent* different release has committed
/// cleanly so an older schema snapshot can never arm a later rollback (`FABLE-01`, `AST-007`).
fn retire_stale_pre_migration_snapshot(data_dir: &Path, committed_version: &str) {
    let meta_path = data_dir.join("store.snapshot.json");
    let Ok(raw) = fs::read_to_string(&meta_path) else {
        return;
    };
    let Ok(meta) =
        serde_json::from_str::<PreMigrationSnapshotMeta>(raw.trim_start_matches('\u{feff}'))
    else {
        return;
    };
    if meta.created_by_release.as_deref().map(str::trim) != Some(committed_version.trim()) {
        let _ = fs::remove_file(&meta_path);
    }
}

/// Restores a WAL-consistent pre-migration SQLite snapshot written by `agentchat-store` before
/// schema migration when rolling back (`fable-04`, `astra-11`, `carbon-05`, `FABLE-01`,
/// `AST-007`, `OPUS-04`, `FABLE-16`).
fn restore_pre_migration_db_if_needed(
    data_dir: &Path,
    rolling_back_from: Option<&str>,
    notes: &mut Vec<String>,
) -> Result<bool, CliError> {
    let meta_path = data_dir.join("store.snapshot.json");
    let raw = match fs::read_to_string(&meta_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(CliError::Io(format!(
                "read pre-migration snapshot metadata {}: {err}",
                meta_path.display()
            )));
        }
    };
    let meta: PreMigrationSnapshotMeta =
        serde_json::from_str(raw.trim_start_matches('\u{feff}'))
            .map_err(|e| CliError::Io(format!("parse {}: {e}", meta_path.display())))?;
    if meta.snapshot_file.is_empty()
        || meta.snapshot_file.contains('/')
        || meta.snapshot_file.contains('\\')
        || meta.snapshot_file.contains("..")
    {
        return Err(CliError::Io(format!(
            "unsafe pre-migration snapshot filename `{}`",
            meta.snapshot_file
        )));
    }
    // Fail closed unless the snapshot belongs to the exact release we are rolling back FROM.
    let expected_rel = rolling_back_from.map(str::trim).filter(|s| !s.is_empty());
    let created_by = meta
        .created_by_release
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if expected_rel.is_none() || created_by != expected_rel {
        notes.push(format!(
            "Skipped stale pre-migration SQLite snapshot (created by {}, rolling back from {}).",
            created_by.unwrap_or("unknown"),
            expected_rel.unwrap_or("unknown")
        ));
        return Ok(false);
    }
    if meta.from_version >= meta.to_version {
        notes.push(format!(
            "Skipped invalid pre-migration SQLite snapshot (schema v{} -> v{}).",
            meta.from_version, meta.to_version
        ));
        return Ok(false);
    }
    if !(meta.snapshot_file.starts_with("store.db.pre-v") && meta.snapshot_file.ends_with(".bak")) {
        notes.push(format!(
            "Skipped pre-migration SQLite snapshot with unexpected filename `{}`.",
            meta.snapshot_file
        ));
        return Ok(false);
    }

    let db_path = data_dir.join("agentchat.db");
    let Some(db_user_version) = read_sqlite_user_version(&db_path)? else {
        notes.push(
            "Skipped pre-migration SQLite snapshot (live database header unavailable).".into(),
        );
        return Ok(false);
    };
    if db_user_version != meta.to_version {
        notes.push(format!(
            "Skipped pre-migration SQLite snapshot (database schema v{db_user_version} does not match snapshot target v{}).",
            meta.to_version
        ));
        return Ok(false);
    }

    let snap_path = data_dir.join(&meta.snapshot_file);
    let snap_meta = fs::symlink_metadata(&snap_path).map_err(|e| {
        CliError::Io(format!(
            "inspect pre-migration snapshot {}: {e}",
            snap_path.display()
        ))
    })?;
    if snap_meta.file_type().is_symlink() || !snap_meta.is_file() {
        return Err(CliError::Io(format!(
            "refusing non-regular pre-migration snapshot {}",
            snap_path.display()
        )));
    }

    // Stage and fsync `tmp_restore` BEFORE moving `agentchat.db` (+ `-wal`/`-shm`) aside so a
    // read/copy/disk-full error never strands the live database (`AST-007`).
    let tmp_restore = data_dir.join(format!(".agentchat.db.restore-{}", std::process::id()));
    let _ = fs::remove_file(&tmp_restore);
    let snap_bytes = fs::read(&snap_path).map_err(|e| {
        CliError::Io(format!(
            "read pre-migration snapshot {}: {e}",
            snap_path.display()
        ))
    })?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_restore)
        .map_err(|e| CliError::Io(format!("create {}: {e}", tmp_restore.display())))?;
    if let Err(e) = f.write_all(&snap_bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_restore);
        return Err(CliError::Io(format!(
            "stage {}: {e}",
            tmp_restore.display()
        )));
    }
    drop(f);

    let failed_base = data_dir.join(format!("agentchat.db.failed-v{}", meta.to_version));
    let mut moved_aside: Vec<(PathBuf, PathBuf)> = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let src = if suffix.is_empty() {
            db_path.clone()
        } else {
            data_dir.join(format!("agentchat.db{suffix}"))
        };
        if src.exists() {
            let dst = if suffix.is_empty() {
                failed_base.clone()
            } else {
                data_dir.join(format!("agentchat.db.failed-v{}{suffix}", meta.to_version))
            };
            let _ = fs::remove_file(&dst);
            if let Err(e) = fs::rename(&src, &dst) {
                for (orig, preserved) in moved_aside.into_iter().rev() {
                    let _ = fs::rename(&preserved, &orig);
                }
                let _ = fs::remove_file(&tmp_restore);
                return Err(CliError::Io(format!(
                    "preserve {} before restore: {e}",
                    src.display()
                )));
            }
            moved_aside.push((src, dst));
        }
    }

    if let Err(e) = fs::rename(&tmp_restore, &db_path) {
        for (orig, preserved) in moved_aside.into_iter().rev() {
            let _ = fs::rename(&preserved, &orig);
        }
        let _ = fs::remove_file(&tmp_restore);
        return Err(CliError::Io(format!(
            "restore pre-migration database into {}: {e}",
            db_path.display()
        )));
    }
    let _ = fs::remove_file(&meta_path);
    notes.push(format!(
        "Restored pre-migration SQLite snapshot (schema v{} -> v{}) and preserved failed DB as {}.",
        meta.to_version,
        meta.from_version,
        failed_base.display()
    ));
    Ok(true)
}

/// Releases always contain the tray, but installers skip it where no desktop can show one. An
/// update must not add it there either.
fn leave_out_unwanted_tray(
    binaries: &mut Vec<(String, Vec<u8>)>,
    target: &Target,
    state_dir: &Path,
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
) {
    let tray = format!("{}{}", brand.bin_tray, platform.exe_suffix);
    let runs_on_demand = InstallReceipt::supervisor(state_dir)
        .is_some_and(|s| s == SUPERVISOR_ON_DEMAND)
        || target.paths.read_host_profile_pin() == Some(RuntimeProfile::Grokbot);
    if runs_on_demand && !bin_dir.join(&tray).exists() {
        binaries.retain(|(name, _)| *name != tray);
    }
}

#[derive(Deserialize)]
struct ConfineMarkerExpiry {
    expires_at: u64,
}

/// Refuses mutating updates whenever any live (non-expired) or unreadable confine marker exists,
/// failing closed on `read_dir` errors other than `NotFound` (`fable-20`, `astra-27`).
///
/// Looks beside the endpoint we were told to use and beside the one this instance's own daemon
/// recorded, so `--endpoint` cannot point the check away from the state it protects.
///
/// # Errors
/// Returns `CliError::Daemon` if an active confined peer turn is detected or marker state cannot be verified.
pub fn refuse_if_confined(target: &Target, now_ms: u64) -> Result<(), CliError> {
    let mut dirs = Vec::new();
    for endpoint in [
        target.endpoint.clone(),
        discover_endpoint(&target.paths, None),
    ] {
        let is_device_namespace = endpoint.starts_with(r"\\.\")
            || endpoint.starts_with(r"\\?\")
            || endpoint.starts_with("//./");
        if !is_device_namespace
            && let Some(parent) = Path::new(&endpoint).parent()
            && parent.is_absolute()
        {
            dirs.push(parent.join("confine"));
        }
    }
    dirs.push(target.paths.runtime_dir().join("confine"));
    dirs.sort();
    dirs.dedup();

    for dir in dirs {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(CliError::Daemon(format!(
                    "refusing to run mutating `agentchat update`: cannot inspect confine directory {}: {err}",
                    dir.display()
                )));
            }
        };
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                CliError::Daemon(format!(
                    "refusing to run mutating `agentchat update`: cannot read confine entry in {}: {err}",
                    dir.display()
                ))
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                return Err(CliError::Daemon(
                    "refusing to run mutating `agentchat update`: unreadable confine marker present"
                        .into(),
                ));
            };
            let Ok(marker) = serde_json::from_slice::<ConfineMarkerExpiry>(&raw) else {
                return Err(CliError::Daemon(
                    "refusing to run mutating `agentchat update`: malformed confine marker present"
                        .into(),
                ));
            };
            if marker.expires_at > now_ms {
                return Err(CliError::Daemon(
                    "refusing to run mutating `agentchat update` while a confined peer turn is active"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Gates mutating source/destination overrides (`--server`, `--releases`, `--from`, `--bin-dir`,
/// plus `AGENTCHAT_SERVER` / `AGENTCHAT_RELEASES_URL` env overrides) behind an interactive
/// terminal unless `--yes` is explicitly supplied in trusted automation (`fable-23`, `astra-57`).
fn enforce_override_tty_gate(
    opts: &UpdateOptions,
    brand: &Brand,
    is_interactive: bool,
) -> Result<(), CliError> {
    let has_env_override = [brand.env_var("SERVER"), brand.env_var("RELEASES_URL")]
        .iter()
        .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()));
    let has_override = opts.server.is_some()
        || opts.releases.is_some()
        || opts.from.is_some()
        || opts.bin_dir.is_some()
        || has_env_override;
    if has_override && !is_interactive && !opts.yes {
        return Err(CliError::NeedsTty(
            "agentchat update with --server/--releases/--from/--bin-dir or env overrides (pass --yes in trusted non-interactive automation)"
                .into(),
        ));
    }
    Ok(())
}

fn is_script_safe_url(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains('\'')
        && !raw.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '$' | '`' | '"' | '\\' | ';')
        })
}

/// Rewrites recognized legacy `<bin_dir>/agentchat-update` shell scripts to the unified safe
/// wrapper (probing `"$CLI" update --help`, single-quoted validated `SERVER`, sibling
/// `dirname "$0"`, never falling back on refusal or `--check`, zero `sh -c`, `fable-10`,
/// `astra-35`, `astra-39`).
fn migrate_legacy_updater_script(
    bin_dir: &Path,
    server_url: Option<&str>,
    platform: PlatformTarget,
    brand: &Brand,
    fs_ops: &dyn FsOps,
) {
    if platform.os == "windows" {
        return;
    }
    let script_path = bin_dir.join(format!("{}-update", brand.bin_cli));
    let Ok(existing) = fs::read_to_string(&script_path) else {
        return;
    };
    let looks_legacy = existing.starts_with("#!/bin/sh")
        && (existing.contains("/install/unix") || existing.contains("agentchat update"));
    if !looks_legacy {
        return;
    }
    let raw_server = server_url
        .map(str::to_string)
        .or_else(|| manifest::parse_server_from_legacy_updater(&existing));
    let validated_server = raw_server
        .as_deref()
        .and_then(|s| validate_remote_url(s, false).ok())
        .map(|u| u.as_str().trim_end_matches('/').to_string())
        .filter(|s| is_script_safe_url(s));

    let mut new_script = String::from("#!/bin/sh\nset -eu\n");
    if let Some(s) = validated_server {
        new_script.push_str(&format!("SERVER='{s}'\n"));
    } else {
        new_script.push_str("SERVER=''\n");
    }
    new_script.push_str("SELF_DIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n");
    new_script.push_str(&format!("CLI=\"$SELF_DIR/{}\"\n", brand.bin_cli));
    new_script.push_str(
        "if [ -x \"$CLI\" ] && \"$CLI\" update --help >/dev/null 2>&1; then\n\
         \texec \"$CLI\" update \"$@\"\n\
         fi\n\
         for arg in \"$@\"; do\n\
         \tcase \"$arg\" in\n\
         \t\t--check|--rollback|--json) echo \"Installed CLI does not support $arg yet; re-run the installer to upgrade.\" >&2; exit 1 ;;\n\
         \tesac\n\
         done\n\
         if [ -z \"$SERVER\" ]; then\n\
         \techo \"No server URL configured for legacy installer fallback.\" >&2\n\
         \texit 1\n\
         fi\n\
         TMP_INSTALLER=$(mktemp \"${TMPDIR:-/tmp}/agentchat-install.XXXXXX\")\n\
         trap 'rm -f \"$TMP_INSTALLER\"' EXIT INT TERM\n\
         case \"$SERVER\" in\n\
         \thttps://*) curl --proto '=https' --proto-redir '=https' -fsSL \"$SERVER/install/unix\" -o \"$TMP_INSTALLER\" ;;\n\
         \t*) curl -fsSL \"$SERVER/install/unix\" -o \"$TMP_INSTALLER\" ;;\n\
         esac\n\
         sh \"$TMP_INSTALLER\" \"$@\"; rc=$?; rm -f \"$TMP_INSTALLER\"; exit \"$rc\"\n",
    );

    let tmp_path = bin_dir.join(format!(
        ".{}-update.tmp-{}",
        brand.bin_cli,
        std::process::id()
    ));
    if fs_ops
        .write_and_sync(&tmp_path, new_script.as_bytes())
        .is_ok()
        && make_executable(&tmp_path, platform, fs_ops).is_ok()
    {
        if fs_ops.rename(&tmp_path, &script_path).is_err() {
            let _ = fs_ops.remove_file(&tmp_path);
        }
    } else {
        let _ = fs_ops.remove_file(&tmp_path);
    }
}

/// Returns the conventional default binary installation directory (`~/.local/bin` on Unix or
/// `%LOCALAPPDATA%\Programs\<slug>` on Windows), independent of `current_exe()`.
pub(crate) fn default_install_bin_dir() -> Result<PathBuf, CliError> {
    if std::env::consts::OS == "windows"
        && let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        return Ok(PathBuf::from(local_app_data)
            .join("Programs")
            .join(Brand::CURRENT.slug));
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| CliError::Io("could not determine target binary directory".into()))?;
    Ok(PathBuf::from(home).join(".local").join("bin"))
}

/// Resolves the target binary directory: `--bin-dir`, else the directory containing the running
/// `agentchat` executable, else `~/.local/bin` (Unix) or `%LOCALAPPDATA%\Programs\agentchat` (Windows).
pub(crate) fn resolve_bin_dir(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        return Ok(parent.to_path_buf());
    }
    default_install_bin_dir()
}

#[cfg(test)]
mod tests;
