//! Multi-binary update transaction: advisory locking, install-directory guards, fsynced journal
//! recovery, pre-swap `--version` smoke checks, Rule-A6 executable permission copy, two-phase
//! swap with unique `<bin_dir>/.agentchat-old/<tx_id>/` Windows quarantine, rollback, and GC.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_brand::Brand;
use serde::{Deserialize, Serialize};

use crate::CliError;
use crate::update::PlatformTarget;
use crate::update::manifest::{InstallReceipt, ReleaseVersion, wall_clock_ms};
use crate::update::service::CommandRunner;

/// Timeout for each staged binary `--version` smoke check.
pub const SMOKE_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Quarantine folder inside `<bin_dir>` holding per-transaction previous binaries.
pub const QUARANTINE_ROOT_NAME: &str = ".agentchat-old";

static TX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Injectable filesystem operations trait for deterministic rollback and Windows locked-image tests.
pub trait FsOps: Send + Sync {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()>;
    fn write_and_sync(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()>;
    fn remove_file(&self, path: &Path) -> std::io::Result<()>;
    fn remove_dir_all(&self, path: &Path) -> std::io::Result<()>;
    fn exists(&self, path: &Path) -> bool;
    fn read_dir_names(&self, path: &Path) -> std::io::Result<Vec<String>>;
    fn copy_permissions(&self, from: &Path, to: &Path) -> std::io::Result<()>;
}

/// Real OS filesystem implementation (strictly Rule-A6-compliant, zero `std::os`).
#[derive(Clone, Copy, Debug, Default)]
pub struct RealFsOps;

impl FsOps for RealFsOps {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        fs::create_dir_all(path)
    }

    fn write_and_sync(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        fs::rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        fs::remove_file(path)
    }

    fn remove_dir_all(&self, path: &Path) -> std::io::Result<()> {
        fs::remove_dir_all(path)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_dir_names(&self, path: &Path) -> std::io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    fn copy_permissions(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        let perms = fs::metadata(from)?.permissions();
        fs::set_permissions(to, perms)
    }
}

/// Exclusive advisory lock guard over `<state_dir>/locks/self-update.lock`.
#[derive(Debug)]
pub struct UpdateLockGuard {
    _file: File,
}

/// Acquires `<state_dir>/locks/self-update.lock` exclusively via portable `File::try_lock()`.
///
/// # Errors
/// Returns `CliError::Io` when another update process holds the lock or the lockfile cannot be opened.
pub fn acquire_update_lock(state_dir: &Path) -> Result<UpdateLockGuard, CliError> {
    let locks_dir = state_dir.join("locks");
    fs::create_dir_all(&locks_dir).map_err(|e| {
        CliError::Io(format!(
            "create update lock directory {}: {e}",
            locks_dir.display()
        ))
    })?;
    let lock_path = locks_dir.join("self-update.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| CliError::Io(format!("open {}: {e}", lock_path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(UpdateLockGuard { _file: file }),
        Err(TryLockError::WouldBlock) => Err(CliError::Io(format!(
            "another `agentchat update` is already running (lock held on {})",
            lock_path.display()
        ))),
        Err(TryLockError::Error(err)) => {
            Err(CliError::Io(format!("lock {}: {err}", lock_path.display())))
        }
    }
}

/// Validates that `bin_dir` is a safe, user-writable self-update destination.
///
/// Refuses:
/// - Package-managed installs (`install.json` with `channel` other than `"script"`/`"local"`).
/// - System/package-manager directories (`/usr/bin`, `/bin`, `/sbin`, `/usr/sbin`, `/nix/store`,
///   Homebrew `Cellar`, `C:\Windows`).
/// - Cargo build output directories (`target/debug`, `target/release`) unless `--bin-dir` was
///   explicitly passed.
/// - Read-only directories.
///
/// # Errors
/// Returns `CliError::Usage` or `CliError::Io` if the target directory is refused or not writable.
pub fn validate_install_dir(
    bin_dir: &Path,
    explicit_bin_dir: bool,
    receipt: Option<&InstallReceipt>,
) -> Result<(), CliError> {
    if let Some(r) = receipt
        && !r.channel.is_empty()
        && r.channel != "script"
        && r.channel != "local"
    {
        return Err(CliError::Usage(format!(
            "Agent Chat was installed via `{}` (not the standalone installer); update it using `{}` instead",
            r.channel, r.channel
        )));
    }

    let normalized = bin_dir.to_string_lossy().replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();

    for forbidden_exact in ["/usr/bin", "/bin", "/sbin", "/usr/sbin"] {
        if trimmed == forbidden_exact {
            return Err(CliError::Usage(format!(
                "refusing to overwrite package-managed system directory `{}`",
                bin_dir.display()
            )));
        }
    }
    if trimmed.starts_with("/nix/store/")
        || trimmed == "/nix/store"
        || lower.contains("/cellar/")
        || lower.ends_with("/homebrew/bin")
        || lower.starts_with("c:/windows")
    {
        return Err(CliError::Usage(format!(
            "refusing to overwrite package-managed or system directory `{}`",
            bin_dir.display()
        )));
    }

    if !explicit_bin_dir && is_cargo_target_dir(bin_dir) {
        return Err(CliError::Usage(format!(
            "refusing to self-update inside a Cargo build directory `{}` (pass `--bin-dir <dir>` to override)",
            bin_dir.display()
        )));
    }

    if bin_dir.exists() {
        let probe = bin_dir.join(format!(
            ".agentchat-write-probe-{}-{}",
            std::process::id(),
            TX_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new().write(true).create_new(true).open(&probe) {
            Ok(_) => {
                let _ = fs::remove_file(&probe);
            }
            Err(e) => {
                return Err(CliError::Io(format!(
                    "binary directory {} is not writable: {e}",
                    bin_dir.display()
                )));
            }
        }
    }

    Ok(())
}

fn is_cargo_target_dir(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    for i in 0..comps.len() {
        if comps[i] == "target" {
            if let Some(next) = comps.get(i + 1)
                && (next == "debug" || next == "release")
            {
                return true;
            }
            if let Some(after) = comps.get(i + 2)
                && (after == "debug" || after == "release")
            {
                return true;
            }
        }
    }
    false
}

/// Phase of an in-flight multi-binary update transaction recorded in `<state_dir>/update.journal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalPhase {
    Staging,
    Swapping,
    Verifying,
    RollingBack,
    Committed,
}

/// Fsynced transaction journal persisted at `<state_dir>/update.journal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateJournal {
    pub tx_id: String,
    pub phase: JournalPhase,
    pub bin_dir: PathBuf,
    pub stage_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    pub binaries: Vec<String>,
    pub moved_to_quarantine: Vec<String>,
    pub moved_to_live: Vec<String>,
}

impl UpdateJournal {
    #[must_use]
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join("update.journal")
    }

    /// Atomically writes and fsyncs `<state_dir>/update.journal`.
    ///
    /// # Errors
    /// Returns `CliError::Io` on I/O or serialization errors.
    pub fn write_fsynced(&self, state_dir: &Path) -> Result<(), CliError> {
        fs::create_dir_all(state_dir)
            .map_err(|e| CliError::Io(format!("create state dir {}: {e}", state_dir.display())))?;
        let dest = Self::path(state_dir);
        let tmp = state_dir.join(format!(
            ".update.journal.tmp-{}-{}",
            std::process::id(),
            TX_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| CliError::Io(format!("serialize update.journal: {e}")))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| CliError::Io(format!("create {}: {e}", tmp.display())))?;
        file.write_all(&body)
            .map_err(|e| CliError::Io(format!("write {}: {e}", tmp.display())))?;
        file.sync_all()
            .map_err(|e| CliError::Io(format!("sync {}: {e}", tmp.display())))?;
        drop(file);
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            CliError::Io(format!("rename update.journal: {e}"))
        })
    }

    /// Removes `<state_dir>/update.journal` if present.
    pub fn remove(state_dir: &Path) {
        let _ = fs::remove_file(Self::path(state_dir));
    }
}

/// Recovers any incomplete update journal left behind by a previous crash or power loss.
///
/// # Errors
/// Returns `CliError::Io` only if a journal file exists but cannot be parsed or restored.
pub fn recover_interrupted_journal(
    state_dir: &Path,
    fs_ops: &dyn FsOps,
) -> Result<Option<String>, CliError> {
    let journal_path = UpdateJournal::path(state_dir);
    if !journal_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&journal_path)
        .map_err(|e| CliError::Io(format!("read {}: {e}", journal_path.display())))?;
    let journal: UpdateJournal = serde_json::from_str(&raw)
        .map_err(|e| CliError::Io(format!("corrupt update.journal: {e}")))?;

    match journal.phase {
        JournalPhase::Committed => {
            UpdateJournal::remove(state_dir);
            Ok(None)
        }
        JournalPhase::Staging => {
            let _ = fs_ops.remove_dir_all(&journal.stage_dir);
            UpdateJournal::remove(state_dir);
            Ok(Some(format!(
                "Cleaned up incomplete staging directory from interrupted update `{}`.",
                journal.tx_id
            )))
        }
        JournalPhase::Swapping | JournalPhase::Verifying | JournalPhase::RollingBack => {
            rollback_swapped_binaries(
                &journal.bin_dir,
                &journal.stage_dir,
                &journal.quarantine_dir,
                &journal.moved_to_quarantine,
                &journal.moved_to_live,
                fs_ops,
            )?;
            let _ = fs_ops.remove_dir_all(&journal.stage_dir);
            UpdateJournal::remove(state_dir);
            Ok(Some(format!(
                "Recovered interrupted update `{}` and restored previous binaries.",
                journal.tx_id
            )))
        }
    }
}

/// Generates a unique transaction ID for staging and `<bin_dir>/.agentchat-old/<tx_id>/`.
#[must_use]
pub fn next_tx_id() -> String {
    let seq = TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("tx-{}-{}-{seq}", wall_clock_ms(), std::process::id())
}

/// Outcome of a completed two-phase swap (prior to daemon restart and health gate).
#[derive(Clone, Debug)]
pub struct SwappedTransaction {
    pub tx_id: String,
    pub stage_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub installed_binaries: Vec<String>,
    pub moved_to_quarantine: Vec<String>,
    pub journal: UpdateJournal,
}

/// Stages binaries on the same filesystem, copies executable permissions (Rule A6: zero `std::os`),
/// runs pre-swap `--version` smoke checks, and performs a two-phase transactional swap with
/// unique `<bin_dir>/.agentchat-old/<tx_id>/` quarantine and set-level rollback on any error.
///
/// # Errors
/// Fails if staging, permission copy, `--version` smoke checks, or either swap phase fails.
/// On swap failure, all previously swapped binaries are automatically rolled back before returning.
#[allow(
    clippy::too_many_arguments,
    reason = "transactional swap takes explicit injectable FS, command runner, and journal state"
)]
pub async fn stage_verify_and_swap(
    state_dir: &Path,
    bin_dir: &Path,
    binaries: &[(String, Vec<u8>)],
    expected_version: Option<&ReleaseVersion>,
    previous_version: Option<&str>,
    allow_downgrade: bool,
    platform: PlatformTarget,
    brand: &Brand,
    fs_ops: &dyn FsOps,
    runner: &dyn CommandRunner,
) -> Result<SwappedTransaction, CliError> {
    fs_ops.create_dir_all(bin_dir).map_err(|e| {
        CliError::Io(format!(
            "create binary directory {}: {e}",
            bin_dir.display()
        ))
    })?;

    let tx_id = next_tx_id();
    let stage_dir = bin_dir.join(format!(".agentchat-stage-{tx_id}"));
    let quarantine_dir = bin_dir.join(QUARANTINE_ROOT_NAME).join(&tx_id);

    fs_ops.create_dir_all(&stage_dir).map_err(|e| {
        CliError::Io(format!(
            "create staging directory {}: {e}",
            stage_dir.display()
        ))
    })?;

    let bin_names: Vec<String> = binaries.iter().map(|(n, _)| n.clone()).collect();
    let mut journal = UpdateJournal {
        tx_id: tx_id.clone(),
        phase: JournalPhase::Staging,
        bin_dir: bin_dir.to_path_buf(),
        stage_dir: stage_dir.clone(),
        quarantine_dir: quarantine_dir.clone(),
        target_version: expected_version.map(|v| v.as_str().to_string()),
        previous_version: previous_version.map(str::to_string),
        binaries: bin_names.clone(),
        moved_to_quarantine: Vec::new(),
        moved_to_live: Vec::new(),
    };
    journal.write_fsynced(state_dir)?;

    // 1. Write all staged binaries and make them executable (Rule A6 portable permissions).
    for (name, bytes) in binaries {
        let staged_path = stage_dir.join(name);
        if let Err(err) = fs_ops.write_and_sync(&staged_path, bytes) {
            let _ = fs_ops.remove_dir_all(&stage_dir);
            UpdateJournal::remove(state_dir);
            return Err(CliError::Io(format!(
                "stage {}: {err}",
                staged_path.display()
            )));
        }
        if let Err(err) = make_executable(&staged_path, platform, fs_ops) {
            let _ = fs_ops.remove_dir_all(&stage_dir);
            UpdateJournal::remove(state_dir);
            return Err(err);
        }
    }

    // 2. Pre-swap `--version` smoke checks BEFORE touching any live file.
    if let Err(err) = smoke_check_staged_binaries(
        &stage_dir,
        &bin_names,
        expected_version,
        allow_downgrade,
        platform,
        brand,
        runner,
    )
    .await
    {
        let _ = fs_ops.remove_dir_all(&stage_dir);
        UpdateJournal::remove(state_dir);
        return Err(err);
    }

    // 3. Two-phase swap: Phase 1 moves existing live binaries to unique `<bin_dir>/.agentchat-old/<tx_id>/`.
    fs_ops.create_dir_all(&quarantine_dir).map_err(|e| {
        let _ = fs_ops.remove_dir_all(&stage_dir);
        UpdateJournal::remove(state_dir);
        CliError::Io(format!(
            "create quarantine directory {}: {e}",
            quarantine_dir.display()
        ))
    })?;

    journal.phase = JournalPhase::Swapping;
    journal.write_fsynced(state_dir)?;

    for name in &bin_names {
        let live = bin_dir.join(name);
        if fs_ops.exists(&live) {
            let quarantined = quarantine_dir.join(name);
            if let Err(err) = fs_ops.rename(&live, &quarantined) {
                // Roll back Phase 1 quarantine moves.
                let _ = rollback_swapped_binaries(
                    bin_dir,
                    &stage_dir,
                    &quarantine_dir,
                    &journal.moved_to_quarantine,
                    &journal.moved_to_live,
                    fs_ops,
                );
                let _ = fs_ops.remove_dir_all(&stage_dir);
                let _ = fs_ops.remove_dir_all(&quarantine_dir);
                UpdateJournal::remove(state_dir);
                return Err(CliError::Io(format!(
                    "move existing binary {} to quarantine {}: {err}",
                    live.display(),
                    quarantined.display()
                )));
            }
            journal.moved_to_quarantine.push(name.clone());
            journal.write_fsynced(state_dir)?;
        }
    }

    // 4. Phase 2 moves all staged binaries into live `bin_dir`.
    for name in &bin_names {
        let staged_path = stage_dir.join(name);
        let live = bin_dir.join(name);
        if let Err(err) = fs_ops.rename(&staged_path, &live) {
            journal.phase = JournalPhase::RollingBack;
            let _ = journal.write_fsynced(state_dir);
            let rollback_res = rollback_swapped_binaries(
                bin_dir,
                &stage_dir,
                &quarantine_dir,
                &journal.moved_to_quarantine,
                &journal.moved_to_live,
                fs_ops,
            );
            let _ = fs_ops.remove_dir_all(&stage_dir);
            UpdateJournal::remove(state_dir);
            let rollback_note = match rollback_res {
                Ok(()) => "previous binaries were restored cleanly".to_string(),
                Err(rb_err) => format!("rollback also encountered an error: {rb_err}"),
            };
            return Err(CliError::Io(format!(
                "install staged binary {} into {}: {err} ({rollback_note})",
                staged_path.display(),
                live.display()
            )));
        }
        journal.moved_to_live.push(name.clone());
        journal.write_fsynced(state_dir)?;
    }

    let _ = fs_ops.remove_dir_all(&stage_dir);
    journal.phase = JournalPhase::Verifying;
    journal.write_fsynced(state_dir)?;

    let moved_to_quarantine = journal.moved_to_quarantine.clone();
    Ok(SwappedTransaction {
        tx_id,
        stage_dir,
        quarantine_dir,
        installed_binaries: bin_names,
        moved_to_quarantine,
        journal,
    })
}

/// Restores quarantined binaries back into `bin_dir` (used on mid-swap failure, crash recovery,
/// and post-restart health-gate rollback).
///
/// # Errors
/// Returns `CliError::Io` if any previously quarantined binary cannot be moved back into place.
pub fn rollback_swapped_binaries(
    bin_dir: &Path,
    stage_dir: &Path,
    quarantine_dir: &Path,
    moved_to_quarantine: &[String],
    moved_to_live: &[String],
    fs_ops: &dyn FsOps,
) -> Result<(), CliError> {
    let rollback_trash = bin_dir
        .join(QUARANTINE_ROOT_NAME)
        .join(format!("rollback-{}", next_tx_id()));
    let _ = fs_ops.create_dir_all(&rollback_trash);

    // Move or delete any newly placed binaries out of `bin_dir` first (rename works even if
    // Windows holds an image lock on the new binary).
    for name in moved_to_live {
        let live = bin_dir.join(name);
        if fs_ops.exists(&live) {
            if fs_ops.exists(stage_dir) && fs_ops.rename(&live, &stage_dir.join(name)).is_ok() {
                continue;
            }
            if fs_ops.rename(&live, &rollback_trash.join(name)).is_ok() {
                continue;
            }
            let _ = fs_ops.remove_file(&live);
        }
    }

    let mut first_err: Option<CliError> = None;
    for name in moved_to_quarantine {
        let quarantined = quarantine_dir.join(name);
        let live = bin_dir.join(name);
        if fs_ops.exists(&quarantined)
            && let Err(err) = fs_ops.rename(&quarantined, &live)
            && first_err.is_none()
        {
            first_err = Some(CliError::Io(format!(
                "restore {} from {}: {err}",
                live.display(),
                quarantined.display()
            )));
        }
    }

    let _ = fs_ops.remove_dir_all(&rollback_trash);
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Restores the previous binary set recorded in `install.json` for `agentchat update --rollback`.
///
/// # Errors
/// Fails when no previous quarantine snapshot exists or swap fails.
pub fn apply_explicit_rollback(
    bin_dir: &Path,
    previous_quarantine_dir: &Path,
    binaries: &[String],
    fs_ops: &dyn FsOps,
) -> Result<(String, PathBuf, Vec<String>), CliError> {
    if binaries.is_empty() {
        return Err(CliError::Usage(
            "previous install receipt lists no binaries to roll back".into(),
        ));
    }
    for name in binaries {
        let src = previous_quarantine_dir.join(name);
        if !fs_ops.exists(&src) {
            return Err(CliError::Io(format!(
                "cannot roll back: previous binary {} is missing",
                src.display()
            )));
        }
    }

    let rollback_tx_id = next_tx_id();
    let displaced_dir = bin_dir.join(QUARANTINE_ROOT_NAME).join(&rollback_tx_id);
    fs_ops.create_dir_all(&displaced_dir).map_err(|e| {
        CliError::Io(format!(
            "create rollback quarantine {}: {e}",
            displaced_dir.display()
        ))
    })?;

    let mut moved_current = Vec::new();
    for name in binaries {
        let live = bin_dir.join(name);
        if fs_ops.exists(&live) {
            if let Err(err) = fs_ops.rename(&live, &displaced_dir.join(name)) {
                // Undo partial moves.
                for prev in &moved_current {
                    let _ = fs_ops.rename(&displaced_dir.join(prev), &bin_dir.join(prev));
                }
                return Err(CliError::Io(format!(
                    "move current binary {} aside during rollback: {err}",
                    live.display()
                )));
            }
            moved_current.push(name.clone());
        }
    }

    let mut restored = Vec::new();
    for name in binaries {
        let src = previous_quarantine_dir.join(name);
        let live = bin_dir.join(name);
        if let Err(err) = fs_ops.rename(&src, &live) {
            // Undo already-restored binaries and put current binaries back.
            for done in &restored {
                let _ = fs_ops.rename(&bin_dir.join(done), &previous_quarantine_dir.join(done));
            }
            for prev in &moved_current {
                let _ = fs_ops.rename(&displaced_dir.join(prev), &bin_dir.join(prev));
            }
            return Err(CliError::Io(format!(
                "restore {} from {}: {err}",
                live.display(),
                src.display()
            )));
        }
        restored.push(name.clone());
    }

    Ok((rollback_tx_id, displaced_dir, restored))
}

/// Opportunistically removes unlocked historical quarantine directories under
/// `<bin_dir>/.agentchat-old/`, preserving any transaction IDs listed in `keep_tx_ids`.
pub fn gc_old_quarantines(bin_dir: &Path, keep_tx_ids: &[&str], fs_ops: &dyn FsOps) {
    let root = bin_dir.join(QUARANTINE_ROOT_NAME);
    let Ok(entries) = fs_ops.read_dir_names(&root) else {
        return;
    };
    for name in entries {
        if keep_tx_ids.iter().any(|k| *k == name) {
            continue;
        }
        let candidate = root.join(&name);
        // Best-effort: Windows locked executables inside old tx dirs fail to unlink until the
        // holding harness exits, and will be reclaimed on a subsequent update.
        let _ = fs_ops.remove_dir_all(&candidate);
    }
}

/// Marks `staged` as executable using portable permission copy (Rule A6).
///
/// Copies permissions from the currently running `agentchat` executable; if that fails, falls back
/// to `chmod 0755` and propagates any failure.
///
/// # Errors
/// Returns `CliError::Io` if neither permission copy nor `chmod 0755` succeeds.
pub fn make_executable(
    staged: &Path,
    platform: PlatformTarget,
    fs_ops: &dyn FsOps,
) -> Result<(), CliError> {
    if platform.os == "windows" {
        return Ok(());
    }
    if let Ok(exe) = std::env::current_exe()
        && fs_ops.copy_permissions(&exe, staged).is_ok()
    {
        return Ok(());
    }
    let status = Command::new("chmod")
        .arg("0755")
        .arg(staged)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| {
            CliError::Io(format!(
                "set executable permissions on {} via chmod: {e}",
                staged.display()
            ))
        })?;
    if !status.success() {
        return Err(CliError::Io(format!(
            "chmod 0755 {} exited with status {status}",
            staged.display()
        )));
    }
    Ok(())
}

/// Smoke-checks staged `agentchat` (and `agentchatd` when present) via `--version` before
/// touching live binaries.
///
/// # Errors
/// Fails if any staged binary fails to execute, exits non-zero, or prints an unexpected version.
async fn smoke_check_staged_binaries(
    stage_dir: &Path,
    binaries: &[String],
    expected_version: Option<&ReleaseVersion>,
    allow_downgrade: bool,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
) -> Result<(), CliError> {
    let cli_name = format!("{}{}", brand.bin_cli, platform.exe_suffix);
    let daemon_name = format!("{}{}", brand.bin_daemon, platform.exe_suffix);

    let mut targets = Vec::new();
    if binaries.iter().any(|b| b == &cli_name) {
        targets.push((cli_name, true));
    }
    if binaries.iter().any(|b| b == &daemon_name) {
        targets.push((daemon_name, false));
    }

    for (bin_name, is_cli) in targets {
        let path = stage_dir.join(&bin_name);
        let prog = path.to_string_lossy().into_owned();
        let outcome = runner
            .run(&prog, &["--version"], None, SMOKE_CHECK_TIMEOUT)
            .await;
        if !outcome.available || !outcome.success {
            return Err(CliError::Io(format!(
                "pre-swap smoke check failed for staged `{bin_name} --version`: {}",
                outcome.stderr.trim()
            )));
        }
        let stdout = outcome.stdout.trim();
        if stdout.is_empty() {
            return Err(CliError::Io(format!(
                "pre-swap smoke check for staged `{bin_name} --version` produced empty output"
            )));
        }
        if let Some(want) = expected_version {
            let matches_expected = stdout.contains(want.as_str());
            let legacy_daemon_ok = !is_cli && allow_downgrade && stdout.contains("0.1.0");
            if !matches_expected && !legacy_daemon_ok {
                return Err(CliError::Io(format!(
                    "pre-swap smoke check version mismatch for `{bin_name}`: expected `{}`, got `{stdout}`",
                    want.as_str()
                )));
            }
        }
    }
    Ok(())
}
