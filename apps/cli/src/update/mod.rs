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
pub mod report;
pub mod service;
pub mod swap;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::AppPaths as _;
use serde::Deserialize;

use crate::CliError;
use crate::ipc::{Target, is_stdin_tty, is_tty};
use crate::update::archive::extract_release_archive;
use crate::update::drift::check_and_optionally_apply_client_drift;
use crate::update::fetch::{canonical_origin, fetch_bytes, join_release_url, sha256_hex};
use crate::update::manifest::{
    InstallReceipt, InstalledReleaseMeta, PreviousInstallMeta, ReleaseVersion, TrustedReleaseKey,
    fetch_release_manifest, fetch_remote_version, lookup_sha256sum, resolve_releases_url,
    wall_clock_ms,
};
use crate::update::report::{UpdateReport, VerificationLevel, print_human_report};
use crate::update::service::{
    CommandRunner, DaemonRpc, IpcDaemonRpc, PreUpdateDaemonState, RealCommandRunner,
    build_restart_advisory, preflight_daemon, restart_services, verify_daemon_health_gate,
};
use crate::update::swap::{
    FsOps, JournalPhase, RealFsOps, UpdateJournal, acquire_update_lock, apply_explicit_rollback,
    gc_old_quarantines, make_executable, recover_interrupted_journal, rollback_swapped_binaries,
    stage_verify_and_swap, validate_install_dir,
};

/// Release version embedded from the single source of truth (`apps/installer/version.txt`).
pub const RELEASE_VERSION: &str = include_str!("../../../installer/version.txt").trim_ascii();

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

    let report = execute_update(target, &opts, &env).await?;

    if opts.json {
        let text =
            serde_json::to_string_pretty(&report).map_err(|e| CliError::Io(e.to_string()))?;
        println!("{text}");
    } else {
        print_human_report(&report, opts.check);
    }
    Ok(())
}

/// Core testable update workflow parameterized by [`UpdateEnv`].
///
/// # Errors
/// See [`run_update`].
pub async fn execute_update(
    target: &Target,
    opts: &UpdateOptions,
    env: &UpdateEnv<'_>,
) -> Result<UpdateReport, CliError> {
    let brand = Brand::CURRENT;
    let current = ReleaseVersion::parse(env.current_version)?;
    let explicit_bin_dir = opts.bin_dir.is_some();
    let bin_dir = resolve_bin_dir(opts.bin_dir.as_deref())?;
    let state_dir = target.paths.state_dir();
    let user_agent = format!("{}-cli/{}", brand.bin_cli, env.current_version);

    // Mutating operations enforce confinement + TTY override guards BEFORE any writes or network I/O.
    if !opts.check {
        refuse_if_confined(target, wall_clock_ms())?;
        enforce_override_tty_gate(opts, env.is_interactive)?;
    }

    if opts.rollback {
        if opts.check {
            return Err(CliError::Usage(
                "`--rollback` cannot be combined with `--check`".into(),
            ));
        }
        return execute_rollback(
            target,
            &bin_dir,
            explicit_bin_dir,
            opts,
            &current,
            &brand,
            env,
        )
        .await;
    }

    if let Some(from_dir) = &opts.from {
        return execute_local_update(
            target,
            from_dir,
            &bin_dir,
            explicit_bin_dir,
            opts,
            &current,
            &brand,
            env,
        )
        .await;
    }

    let existing_receipt = InstallReceipt::load(&state_dir);

    // Strictly read-only discovery for `--check` (and initial check before locking).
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
    let (latest, manifest_target, verification_level, min_updatable_from) =
        if let Some((manifest, level)) = release_manifest {
            let ver = ReleaseVersion::parse(&manifest.version)?;
            let target_rec = manifest.targets.get(&target_key).cloned();
            (Some(ver), target_rec, level, manifest.min_updatable_from)
        } else {
            let ver = fetch_remote_version(&releases_url, &user_agent).await?;
            (ver, None, VerificationLevel::Sha256Only, None)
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

    let archive_name = manifest_target
        .as_ref()
        .map_or_else(|| default_archive_name.clone(), |t| t.archive.clone());

    let mut notes = Vec::new();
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
            // Check whether SHA256SUMS matches our recorded receipt hash.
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
        let mut report = UpdateReport::new(
            status_str,
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            source_display,
            bin_dir.display().to_string(),
        );
        report.update_available = update_available;
        report.archive = Some(archive_name);
        report.notes = notes;
        return Ok(report);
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
        let mut report = UpdateReport::new(
            "up_to_date",
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            source_display,
            bin_dir.display().to_string(),
        );
        report.archive = Some(archive_name);
        report.notes = notes;
        return Ok(report);
    }

    // Acquire exclusive self-update lock, validate destination dir, recover any interrupted journal.
    let _lock = acquire_update_lock(&state_dir)?;
    validate_install_dir(&bin_dir, explicit_bin_dir, existing_receipt.as_ref())?;
    if let Some(recovery_note) = recover_interrupted_journal(&state_dir, env.fs_ops)? {
        notes.push(recovery_note);
    }

    let pre_daemon = preflight_daemon(env.rpc, !opts.no_restart, opts.force, &mut notes).await?;

    // Resolve expected SHA-256 (from `release.json` target record or `SHA256SUMS`).
    let (expected_sha, expected_size, expected_bin_shas) = if let Some(rec) = manifest_target {
        (
            rec.sha256.to_ascii_lowercase(),
            (rec.size > 0).then_some(rec.size),
            rec.binaries,
        )
    } else {
        let sums_url = join_release_url(&releases_url, "SHA256SUMS")?;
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

    let archive_url = join_release_url(&releases_url, &archive_name)?;
    let archive_bytes = fetch_bytes(
        &archive_url,
        MAX_ARCHIVE_BYTES,
        DOWNLOAD_TIMEOUT,
        &user_agent,
    )
    .await
    .map_err(|e| CliError::Io(format!("download {archive_name} from {archive_url}: {e}")))?;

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

    let extracted = extract_release_archive(&archive_bytes, env.platform, &brand)?;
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

    let swapped = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &extracted,
        latest.as_ref(),
        Some(current.as_str()),
        opts.allow_downgrade,
        env.platform,
        &brand,
        env.fs_ops,
        env.runner,
    )
    .await?;

    let (restarted_services, connected_shims) = finish_post_swap_with_health_gate(
        &state_dir,
        &bin_dir,
        &swapped,
        latest.as_ref().map(ReleaseVersion::as_str),
        opts,
        &pre_daemon,
        &brand,
        &mut notes,
        env,
    )
    .await?;

    // Commit journal and persist `<state_dir>/install.json` receipt.
    let mut final_journal = swapped.journal.clone();
    final_journal.phase = JournalPhase::Committed;
    let _ = final_journal.write_fsynced(&state_dir);
    UpdateJournal::remove(&state_dir);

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
        latest
            .as_ref()
            .map_or(current.as_str(), ReleaseVersion::as_str),
        Some(actual_sha.clone()),
        &swapped,
        current.as_str(),
    );
    receipt.save(&state_dir)?;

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

    let (config_drift, clients_applied) = check_and_optionally_apply_client_drift(
        &bin_dir,
        env.platform,
        &brand,
        opts.apply_clients,
        &mut notes,
        env.runner,
    )
    .await?;

    let restart_advisory = build_restart_advisory(&connected_shims, true, &brand);

    let mut report = UpdateReport::new(
        "updated",
        current.as_str(),
        latest.as_ref().map(|v| v.as_str().to_string()),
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
    report.clients_applied = clients_applied;
    report.config_drift = config_drift;
    report.connected_shims = connected_shims;
    report.restart_advisory = restart_advisory;
    report.notes = notes;
    Ok(report)
}

#[allow(
    clippy::too_many_arguments,
    reason = "local update mirrors remote update orchestration with explicit directory and env"
)]
async fn execute_local_update(
    target: &Target,
    from_dir: &Path,
    bin_dir: &Path,
    explicit_bin_dir: bool,
    opts: &UpdateOptions,
    current: &ReleaseVersion,
    brand: &Brand,
    env: &UpdateEnv<'_>,
) -> Result<UpdateReport, CliError> {
    if !from_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "`--from` path is not a directory: {}",
            from_dir.display()
        )));
    }
    let state_dir = target.paths.state_dir();
    let existing_receipt = InstallReceipt::load(&state_dir);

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

    let cli_name = format!("{}{}", brand.bin_cli, env.platform.exe_suffix);
    if !found.iter().any(|(name, _)| name == &cli_name) {
        return Err(CliError::Io(format!(
            "`{cli_name}` not found in local directory {}",
            from_dir.display()
        )));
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
        return Ok(report);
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
        let mut report = UpdateReport::new(
            "up_to_date",
            current.as_str(),
            latest.as_ref().map(|v| v.as_str().to_string()),
            from_dir.display().to_string(),
            bin_dir.display().to_string(),
        );
        report.verification_level = verification_level;
        report.sha256 = verified_sha;
        return Ok(report);
    }

    let _lock = acquire_update_lock(&state_dir)?;
    validate_install_dir(bin_dir, explicit_bin_dir, existing_receipt.as_ref())?;
    let mut notes = Vec::new();
    if let Some(recovery_note) = recover_interrupted_journal(&state_dir, env.fs_ops)? {
        notes.push(recovery_note);
    }
    let pre_daemon = preflight_daemon(env.rpc, !opts.no_restart, opts.force, &mut notes).await?;

    let swapped = stage_verify_and_swap(
        &state_dir,
        bin_dir,
        &found,
        latest.as_ref(),
        Some(current.as_str()),
        opts.allow_downgrade,
        env.platform,
        brand,
        env.fs_ops,
        env.runner,
    )
    .await?;

    let (restarted_services, connected_shims) = finish_post_swap_with_health_gate(
        &state_dir,
        bin_dir,
        &swapped,
        latest.as_ref().map(ReleaseVersion::as_str),
        opts,
        &pre_daemon,
        brand,
        &mut notes,
        env,
    )
    .await?;

    let mut final_journal = swapped.journal.clone();
    final_journal.phase = JournalPhase::Committed;
    let _ = final_journal.write_fsynced(&state_dir);
    UpdateJournal::remove(&state_dir);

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
        latest
            .as_ref()
            .map_or(current.as_str(), ReleaseVersion::as_str),
        verified_sha.clone(),
        &swapped,
        current.as_str(),
    );
    receipt.save(&state_dir)?;

    gc_old_quarantines(bin_dir, &[swapped.tx_id.as_str()], env.fs_ops);

    let (config_drift, clients_applied) = check_and_optionally_apply_client_drift(
        bin_dir,
        env.platform,
        brand,
        opts.apply_clients,
        &mut notes,
        env.runner,
    )
    .await?;

    let restart_advisory = build_restart_advisory(&connected_shims, true, brand);

    let mut report = UpdateReport::new(
        "updated",
        current.as_str(),
        latest.as_ref().map(|v| v.as_str().to_string()),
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
    report.clients_applied = clients_applied;
    report.config_drift = config_drift;
    report.connected_shims = connected_shims;
    report.restart_advisory = restart_advisory;
    report.notes = notes;
    Ok(report)
}

async fn execute_rollback(
    target: &Target,
    bin_dir: &Path,
    explicit_bin_dir: bool,
    opts: &UpdateOptions,
    current: &ReleaseVersion,
    brand: &Brand,
    env: &UpdateEnv<'_>,
) -> Result<UpdateReport, CliError> {
    let state_dir = target.paths.state_dir();
    let _lock = acquire_update_lock(&state_dir)?;
    let receipt = InstallReceipt::load(&state_dir).ok_or_else(|| {
        CliError::Usage("no install.json receipt found; nothing to roll back to".into())
    })?;
    validate_install_dir(bin_dir, explicit_bin_dir, Some(&receipt))?;

    let previous = receipt.previous.clone().ok_or_else(|| {
        CliError::Usage(
            "install.json has no previous update snapshot available for `--rollback`".into(),
        )
    })?;

    let mut notes = Vec::new();
    let pre_daemon = preflight_daemon(env.rpc, !opts.no_restart, opts.force, &mut notes).await?;
    let prev_quarantine = PathBuf::from(&previous.quarantine_dir);
    let (rollback_tx_id, displaced_dir, restored_binaries) =
        apply_explicit_rollback(bin_dir, &prev_quarantine, &previous.binaries, env.fs_ops)?;

    let mut restarted_services = Vec::new();
    let mut connected_shims = pre_daemon.connected_shims.clone();
    if opts.no_restart {
        notes.push("Skipped service restart (`--no-restart`).".to_string());
    } else {
        restarted_services = restart_services(
            bin_dir,
            env.platform,
            brand,
            &restored_binaries,
            &pre_daemon,
            &mut notes,
            env.runner,
            env.rpc,
        )
        .await;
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
                connected_shims = gate.connected_shims;
            } else {
                notes.push(format!(
                    "Rolled back binaries, but daemon health check reported: {}",
                    gate.detail.unwrap_or_else(|| "unknown".into())
                ));
            }
        }
    }

    let mut updated_receipt = receipt.clone();
    updated_receipt.current = Some(InstalledReleaseMeta {
        version: previous.version.clone(),
        archive_sha256: None,
        tx_id: Some(rollback_tx_id.clone()),
    });
    updated_receipt.previous = Some(PreviousInstallMeta {
        version: current.as_str().to_string(),
        tx_id: rollback_tx_id.clone(),
        quarantine_dir: displaced_dir.display().to_string(),
        binaries: restored_binaries.clone(),
    });
    updated_receipt.installed_at_ms = wall_clock_ms();
    updated_receipt.binaries = restored_binaries.clone();
    updated_receipt.save(&state_dir)?;

    let restart_advisory = build_restart_advisory(&connected_shims, true, brand);

    let mut report = UpdateReport::new(
        "rolled_back",
        current.as_str(),
        Some(previous.version),
        prev_quarantine.display().to_string(),
        bin_dir.display().to_string(),
    );
    report.applied = true;
    report.tx_id = Some(rollback_tx_id);
    report.installed_binaries = restored_binaries;
    report.restarted_services = restarted_services;
    report.connected_shims = connected_shims;
    report.restart_advisory = restart_advisory;
    report.notes = notes;
    Ok(report)
}

#[allow(
    clippy::too_many_arguments,
    reason = "post-swap restart + health gate needs transaction state to perform automatic rollback"
)]
async fn finish_post_swap_with_health_gate(
    state_dir: &Path,
    bin_dir: &Path,
    swapped: &swap::SwappedTransaction,
    expected_version: Option<&str>,
    opts: &UpdateOptions,
    pre_daemon: &PreUpdateDaemonState,
    brand: &Brand,
    notes: &mut Vec<String>,
    env: &UpdateEnv<'_>,
) -> Result<(Vec<String>, Vec<report::ConnectedShimReport>), CliError> {
    if opts.no_restart {
        notes.push("Skipped service restart (`--no-restart`).".to_string());
        return Ok((Vec::new(), pre_daemon.connected_shims.clone()));
    }

    let restarted = restart_services(
        bin_dir,
        env.platform,
        brand,
        &swapped.installed_binaries,
        pre_daemon,
        notes,
        env.runner,
        env.rpc,
    )
    .await;

    if !restarted.iter().any(|s| s == brand.bin_daemon) {
        return Ok((restarted, pre_daemon.connected_shims.clone()));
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
        return Ok((restarted, gate.connected_shims));
    }

    // Automatic binary rollback on post-restart health-gate failure!
    let mut rb_journal = swapped.journal.clone();
    rb_journal.phase = JournalPhase::RollingBack;
    let _ = rb_journal.write_fsynced(state_dir);

    let rollback_result = rollback_swapped_binaries(
        bin_dir,
        &swapped.stage_dir,
        &swapped.quarantine_dir,
        &swapped.moved_to_quarantine,
        &swapped.installed_binaries,
        env.fs_ops,
    );

    if rollback_result.is_ok() {
        let mut rb_notes = Vec::new();
        let _ = restart_services(
            bin_dir,
            env.platform,
            brand,
            &swapped.moved_to_quarantine,
            pre_daemon,
            &mut rb_notes,
            env.runner,
            env.rpc,
        )
        .await;
    }
    UpdateJournal::remove(state_dir);

    let reason = gate
        .detail
        .unwrap_or_else(|| "daemon failed post-restart health check".into());
    match rollback_result {
        Ok(()) => Err(CliError::Daemon(format!(
            "updated daemon failed post-restart health gate ({reason}); previous binaries were automatically rolled back"
        ))),
        Err(rb_err) => Err(CliError::Daemon(format!(
            "updated daemon failed post-restart health gate ({reason}); automatic rollback also failed: {rb_err}"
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
        }),
        previous,
        installed_at_ms: wall_clock_ms(),
        binaries: swapped.installed_binaries.clone(),
    }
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
    let Ok(sums_url) = join_release_url(releases_url, "SHA256SUMS") else {
        return false;
    };
    let Ok(Some(bytes)) =
        fetch::fetch_bytes_optional(&sums_url, MAX_METADATA_BYTES, METADATA_TIMEOUT, user_agent)
            .await
    else {
        return false;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };
    lookup_sha256sum(&text, archive_name).is_some_and(|sha| sha == recorded_sha)
}

#[derive(Deserialize)]
struct ConfineMarkerExpiry {
    expires_at: u64,
}

/// Refuses mutating updates whenever any live (non-expired) or unreadable confine marker exists.
///
/// # Errors
/// Returns `CliError::Daemon` if an active confined peer turn is detected (fail-closed).
pub fn refuse_if_confined(target: &Target, now_ms: u64) -> Result<(), CliError> {
    let mut dirs = Vec::new();
    let is_device_namespace = target.endpoint.starts_with(r"\\.\")
        || target.endpoint.starts_with(r"\\?\")
        || target.endpoint.starts_with("//./");
    if !is_device_namespace
        && let Some(parent) = Path::new(&target.endpoint).parent()
        && parent.is_absolute()
    {
        dirs.push(parent.join("confine"));
    }
    let portable = target.paths.runtime_dir().join("confine");
    if !dirs.contains(&portable) {
        dirs.push(portable);
    }

    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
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

/// Gates mutating source/destination overrides (`--server`, `--releases`, `--from`, `--bin-dir`)
/// behind an interactive terminal unless `--yes` is explicitly supplied in trusted automation.
fn enforce_override_tty_gate(opts: &UpdateOptions, is_interactive: bool) -> Result<(), CliError> {
    let has_override = opts.server.is_some()
        || opts.releases.is_some()
        || opts.from.is_some()
        || opts.bin_dir.is_some();
    if has_override && !is_interactive && !opts.yes {
        return Err(CliError::NeedsTty(
            "agentchat update with --server/--releases/--from/--bin-dir (pass --yes in trusted non-interactive automation)"
                .into(),
        ));
    }
    Ok(())
}

/// Rewrites recognized legacy `<bin_dir>/agentchat-update` shell scripts so they delegate to
/// `agentchat update "$@"` instead of piping `curl | sh`.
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
    let server = server_url
        .map(str::to_string)
        .or_else(|| manifest::parse_server_from_legacy_updater(&existing));
    let cli_path = bin_dir.join(brand.bin_cli);
    let mut new_script = String::from("#!/bin/sh\nset -eu\n");
    if let Some(s) = server {
        new_script.push_str(&format!("SERVER=\"{s}\"\n"));
    }
    new_script.push_str(&format!("exec \"{}\" update \"$@\"\n", cli_path.display()));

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

#[cfg(test)]
mod tests;
