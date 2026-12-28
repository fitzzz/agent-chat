//! Multi-binary update transaction: advisory locking, install-directory guards, fsynced journal
//! recovery, pre-swap `--version` smoke checks, Rule-A6 executable permission copy, two-phase
//! swap with unique `<bin_dir>/.agentchat-old/<tx_id>/` Windows quarantine, rollback, and GC.

use std::collections::{BTreeMap, BTreeSet};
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
use crate::update::fetch::sha256_hex;
use crate::update::manifest::{InstallReceipt, ReleaseVersion, wall_clock_ms};
use crate::update::service::CommandRunner;

/// Timeout for each staged binary `--version` smoke check.
pub const SMOKE_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Quarantine folder inside `<bin_dir>` holding per-transaction previous binaries.
pub const QUARANTINE_ROOT_NAME: &str = ".agentchat-old";

/// Ownership marker file written inside every quarantine transaction directory before GC may ever
/// remove it (`astra-05`).
pub const QUARANTINE_MARKER_FILE: &str = ".agentchat-tx";

/// Brief retry budget for acquiring the exclusive self-update lock when hook probes momentarily
/// hold a shared lock (`fable-23`).
const UPDATE_LOCK_MAX_ATTEMPTS: u32 = 20;
const UPDATE_LOCK_RETRY_STEP: Duration = Duration::from_millis(25);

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

/// Exclusive advisory lock guard over `<state_dir>/locks/self-update.lock` and, where it exists,
/// the binary directory.
#[derive(Debug)]
pub struct UpdateLockGuard {
    _state: File,
    _bin_dir: Option<File>,
}

/// Held while binaries in a directory change. Profiles keep their state apart but share binaries.
const BIN_DIR_LOCK_FILE: &str = ".agentchat-update.lock";

/// Acquires `<state_dir>/locks/self-update.lock` and `<bin_dir>/.agentchat-update.lock`
/// exclusively via portable `File::try_lock()`, retrying briefly (`<= 500ms`) so transient shared
/// hook lock probes never cause spurious failures (`fable-23`).
///
/// A binary directory that does not exist or that we may not write to is not locked: this update
/// cannot change anything in it.
///
/// # Errors
/// Returns `CliError::Io` when another update process holds a lock or a lockfile cannot be opened.
pub fn acquire_update_lock(state_dir: &Path, bin_dir: &Path) -> Result<UpdateLockGuard, CliError> {
    let locks_dir = state_dir.join("locks");
    fs::create_dir_all(&locks_dir).map_err(|e| {
        CliError::Io(format!(
            "create update lock directory {}: {e}",
            locks_dir.display()
        ))
    })?;
    let state_lock = locks_dir.join("self-update.lock");
    let state = open_lock_file(&state_lock)
        .map_err(|e| CliError::Io(format!("open {}: {e}", state_lock.display())))?;
    lock_or_refuse(&state, &state_lock)?;

    let bin_lock = bin_dir.join(BIN_DIR_LOCK_FILE);
    let bin_dir = match open_lock_file(&bin_lock) {
        Ok(file) => {
            lock_or_refuse(&file, &bin_lock)?;
            Some(file)
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            None
        }
        Err(e) => return Err(CliError::Io(format!("open {}: {e}", bin_lock.display()))),
    };
    Ok(UpdateLockGuard {
        _state: state,
        _bin_dir: bin_dir,
    })
}

fn open_lock_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
}

fn lock_or_refuse(file: &File, path: &Path) -> Result<(), CliError> {
    let mut attempts = 0u32;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                attempts += 1;
                if attempts >= UPDATE_LOCK_MAX_ATTEMPTS {
                    return Err(CliError::Io(format!(
                        "another `agentchat update` is already running (lock held on {})",
                        path.display()
                    )));
                }
                std::thread::sleep(UPDATE_LOCK_RETRY_STEP);
            }
            Err(TryLockError::Error(err)) => {
                return Err(CliError::Io(format!("lock {}: {err}", path.display())));
            }
        }
    }
}

/// Canonicalizes `path` (or its deepest existing ancestor joined with remaining segments) so
/// symlinks and `..` segments cannot bypass install-directory guards (`astra-06`).
#[must_use]
pub fn canonicalize_install_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for part in suffix.into_iter().rev() {
                canon.push(part);
            }
            return canon;
        }
        cur = parent;
    }
    path.to_path_buf()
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

    let canonical_bin = canonicalize_install_path(bin_dir);
    for check_path in [bin_dir, canonical_bin.as_path()] {
        let normalized = check_path.to_string_lossy().replace('\\', "/");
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

        if !explicit_bin_dir && is_cargo_target_dir(check_path) {
            return Err(CliError::Usage(format!(
                "refusing to self-update inside a Cargo build directory `{}` (pass `--bin-dir <dir>` to override)",
                bin_dir.display()
            )));
        }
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

/// Kind of transaction recorded in `<state_dir>/update.journal`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalKind {
    #[default]
    Update,
    ExplicitRollback,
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

/// Fsynced write-ahead transaction journal persisted at `<state_dir>/update.journal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateJournal {
    pub tx_id: String,
    #[serde(default)]
    pub kind: JournalKind,
    pub phase: JournalPhase,
    pub bin_dir: PathBuf,
    pub stage_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    pub binaries: Vec<String>,
    /// Subset of `binaries` that existed in `bin_dir` BEFORE Phase 1 started (write-ahead so
    /// crash recovery never deletes a pre-existing original binary, `fable-06`, `astra-07`, `astra-08`).
    #[serde(default)]
    pub pre_existing: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pre_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub new_hashes: BTreeMap<String, String>,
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

/// Returns `true` ONLY when `journal.stage_dir` is a disposable `.agentchat-stage-*` folder
/// directly inside `journal.bin_dir` belonging to a forward `Update` transaction and NOT
/// referenced as `receipt.previous.quarantine_dir` (`FABLE-04`, `AST-009`).
fn is_safe_transient_stage_dir(journal: &UpdateJournal, receipt: Option<&InstallReceipt>) -> bool {
    if journal.kind == JournalKind::ExplicitRollback {
        return false;
    }
    if let Some(prev) = receipt.and_then(|r| r.previous.as_ref())
        && canonicalize_install_path(&journal.stage_dir)
            == canonicalize_install_path(Path::new(&prev.quarantine_dir))
    {
        return false;
    }
    let Some(name) = journal.stage_dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.starts_with(".agentchat-stage-") {
        return false;
    }
    journal.stage_dir.parent().is_some_and(|p| {
        canonicalize_install_path(p) == canonicalize_install_path(&journal.bin_dir)
    })
}

/// Recovers any incomplete update journal left behind by a previous crash or power loss.
///
/// Receipt-aware for `Verifying`: if `install.json` already committed `journal.tx_id`, rolls
/// forward cleanly instead of rolling back (`FABLE-05`, `AST-011`). Never deletes a rollback
/// source quarantine directory (`FABLE-04`, `AST-009`).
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
    let receipt = InstallReceipt::load_strict(state_dir).ok().flatten();

    match journal.phase {
        JournalPhase::Committed => {
            if is_safe_transient_stage_dir(&journal, receipt.as_ref()) {
                let _ = fs_ops.remove_dir_all(&journal.stage_dir);
            }
            UpdateJournal::remove(state_dir);
            Ok(None)
        }
        JournalPhase::Staging => {
            if is_safe_transient_stage_dir(&journal, receipt.as_ref()) {
                let _ = fs_ops.remove_dir_all(&journal.stage_dir);
            }
            UpdateJournal::remove(state_dir);
            Ok(Some(format!(
                "Cleaned up incomplete staging directory from interrupted update `{}`.",
                journal.tx_id
            )))
        }
        JournalPhase::Verifying
            if receipt
                .as_ref()
                .and_then(|r| r.current.as_ref())
                .and_then(|c| c.tx_id.as_deref())
                == Some(journal.tx_id.as_str()) =>
        {
            // Crash occurred AFTER `install.json` durably committed `journal.tx_id` and BEFORE
            // `UpdateJournal::remove`; roll FORWARD instead of undoing the committed install.
            if is_safe_transient_stage_dir(&journal, receipt.as_ref()) {
                let _ = fs_ops.remove_dir_all(&journal.stage_dir);
            }
            UpdateJournal::remove(state_dir);
            Ok(Some(format!(
                "Finalized already-committed update `{}` after interrupted cleanup.",
                journal.tx_id
            )))
        }
        JournalPhase::Swapping | JournalPhase::Verifying | JournalPhase::RollingBack => {
            rollback_journaled_binaries(&journal, fs_ops)?;
            if is_safe_transient_stage_dir(&journal, receipt.as_ref()) {
                let _ = fs_ops.remove_dir_all(&journal.stage_dir);
            }
            UpdateJournal::remove(state_dir);
            Ok(Some(format!(
                "Recovered interrupted update `{}` and restored previous binaries.",
                journal.tx_id
            )))
        }
    }
}

/// Checks whether an interrupted `Verifying` journal exists on disk whose receipt has NOT yet
/// committed `tx_id`, returning its parsed journal so callers can reconcile/stop a running daemon
/// before rolling binaries back (`AST-011`).
#[must_use]
pub(crate) fn pending_verifying_journal(state_dir: &Path) -> Option<UpdateJournal> {
    let journal_path = UpdateJournal::path(state_dir);
    let raw = fs::read_to_string(&journal_path).ok()?;
    let journal: UpdateJournal = serde_json::from_str(&raw).ok()?;
    if journal.phase != JournalPhase::Verifying {
        return None;
    }
    let committed = InstallReceipt::load_strict(state_dir)
        .ok()
        .flatten()
        .and_then(|r| r.current)
        .and_then(|c| c.tx_id)
        .as_deref()
        == Some(journal.tx_id.as_str());
    (!committed).then_some(journal)
}

fn ensure_quarantine_root_not_symlink(bin_dir: &Path) -> Result<PathBuf, CliError> {
    let root = bin_dir.join(QUARANTINE_ROOT_NAME);
    if let Ok(meta) = fs::symlink_metadata(&root)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(CliError::Io(format!(
            "refusing unsafe quarantine root {}: must be a real directory, not a symlink",
            root.display()
        )));
    }
    Ok(root)
}

fn write_quarantine_marker(
    quarantine_dir: &Path,
    tx_id: &str,
    fs_ops: &dyn FsOps,
) -> Result<(), CliError> {
    let marker = quarantine_dir.join(QUARANTINE_MARKER_FILE);
    if !fs_ops.exists(&marker) {
        fs_ops
            .write_and_sync(&marker, format!("{tx_id}\n").as_bytes())
            .map_err(|e| {
                CliError::Io(format!("write quarantine marker {}: {e}", marker.display()))
            })?;
    }
    Ok(())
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
    pub quarantine_dir: PathBuf,
    pub installed_binaries: Vec<String>,
    pub moved_to_quarantine: Vec<String>,
    pub observed_version: Option<ReleaseVersion>,
    pub journal: UpdateJournal,
}

/// Stages binaries on the same filesystem, copies executable permissions (Rule A6: zero `std::os`),
/// runs pre-swap `--version` smoke checks, enforces anti-downgrade against observed versions, and
/// performs a write-ahead journaled two-phase transactional swap with unique
/// `<bin_dir>/.agentchat-old/<tx_id>/` quarantine and idempotent set-level rollback on any error.
///
/// # Errors
/// Fails if staging, permission copy, `--version` smoke checks, downgrade policy, or either swap
/// phase fails. On swap or journal-write failure, previously swapped binaries are automatically
/// rolled back before returning; if rollback itself fails, `update.journal` and quarantine are
/// preserved for crash recovery (`fable-06`, `astra-07`, `astra-08`, `astra-09`).
#[allow(
    clippy::too_many_arguments,
    reason = "transactional swap takes explicit injectable FS, command runner, and journal state"
)]
pub async fn stage_verify_and_swap(
    state_dir: &Path,
    bin_dir: &Path,
    binaries: &[(String, Vec<u8>)],
    expected_version: Option<&ReleaseVersion>,
    current_version: Option<&ReleaseVersion>,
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
    ensure_quarantine_root_not_symlink(bin_dir)?;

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
    let mut pre_existing = Vec::new();
    let mut pre_hashes = BTreeMap::new();
    let mut new_hashes = BTreeMap::new();
    for (name, bytes) in binaries {
        new_hashes.insert(name.clone(), sha256_hex(bytes));
        let live = bin_dir.join(name);
        if fs_ops.exists(&live) {
            pre_existing.push(name.clone());
            if let Ok(old_bytes) = fs::read(&live) {
                pre_hashes.insert(name.clone(), sha256_hex(&old_bytes));
            }
        }
    }

    let mut journal = UpdateJournal {
        tx_id: tx_id.clone(),
        kind: JournalKind::Update,
        phase: JournalPhase::Staging,
        bin_dir: bin_dir.to_path_buf(),
        stage_dir: stage_dir.clone(),
        quarantine_dir: quarantine_dir.clone(),
        target_version: expected_version.map(|v| v.as_str().to_string()),
        previous_version: current_version.map(|v| v.as_str().to_string()),
        binaries: bin_names.clone(),
        pre_existing,
        pre_hashes,
        new_hashes,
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

    // 2. Pre-swap `--version` smoke checks BEFORE touching any live file (`fable-22`, `astra-15`, `astra-58`).
    let observed_version = match smoke_check_staged_binaries(
        &stage_dir,
        &bin_names,
        expected_version,
        current_version,
        allow_downgrade,
        platform,
        brand,
        runner,
    )
    .await
    {
        Ok(ver) => ver,
        Err(err) => {
            let _ = fs_ops.remove_dir_all(&stage_dir);
            UpdateJournal::remove(state_dir);
            return Err(err);
        }
    };
    if journal.target_version.is_none()
        && let Some(ref obs) = observed_version
    {
        journal.target_version = Some(obs.as_str().to_string());
    }

    // 3. Two-phase swap: create quarantine + ownership marker and write-ahead journal BEFORE first rename.
    fs_ops.create_dir_all(&quarantine_dir).map_err(|e| {
        let _ = fs_ops.remove_dir_all(&stage_dir);
        UpdateJournal::remove(state_dir);
        CliError::Io(format!(
            "create quarantine directory {}: {e}",
            quarantine_dir.display()
        ))
    })?;
    if let Err(err) = write_quarantine_marker(&quarantine_dir, &tx_id, fs_ops) {
        let _ = fs_ops.remove_dir_all(&stage_dir);
        let _ = fs_ops.remove_dir_all(&quarantine_dir);
        UpdateJournal::remove(state_dir);
        return Err(err);
    }

    journal.phase = JournalPhase::Swapping;
    if let Err(err) = journal.write_fsynced(state_dir) {
        let _ = fs_ops.remove_dir_all(&stage_dir);
        let _ = fs_ops.remove_dir_all(&quarantine_dir);
        UpdateJournal::remove(state_dir);
        return Err(err);
    }

    // Helper closure for aborting once any rename may have occurred (`fable-06`, `astra-07`, `astra-08`).
    let abort_and_rollback = |journal: &mut UpdateJournal, err_msg: String| -> CliError {
        journal.phase = JournalPhase::RollingBack;
        let _ = journal.write_fsynced(state_dir);
        let rollback_res = rollback_journaled_binaries(journal, fs_ops);
        let _ = fs_ops.remove_dir_all(&journal.stage_dir);
        match rollback_res {
            Ok(()) => {
                // Only remove journal and quarantine once rollback completely succeeded!
                let _ = fs_ops.remove_dir_all(&journal.quarantine_dir);
                UpdateJournal::remove(state_dir);
                CliError::Io(format!(
                    "{err_msg} (previous binaries were restored cleanly)"
                ))
            }
            Err(rb_err) => {
                // Preserve journal (RollingBack) + quarantine for next run recovery (`astra-07`, `astra-08`).
                CliError::Io(format!(
                    "{err_msg} (rollback also encountered an error: {rb_err}; journal preserved for recovery)"
                ))
            }
        }
    };

    // Phase 1: move existing live binaries into `<bin_dir>/.agentchat-old/<tx_id>/`.
    for name in &bin_names {
        let live = bin_dir.join(name);
        if fs_ops.exists(&live) {
            let quarantined = quarantine_dir.join(name);
            if let Err(err) = fs_ops.rename(&live, &quarantined) {
                return Err(abort_and_rollback(
                    &mut journal,
                    format!(
                        "move existing binary {} to quarantine {}: {err}",
                        live.display(),
                        quarantined.display()
                    ),
                ));
            }
            journal.moved_to_quarantine.push(name.clone());
            if let Err(err) = journal.write_fsynced(state_dir) {
                return Err(abort_and_rollback(
                    &mut journal,
                    format!("persist swap journal after quarantining {name}: {err}"),
                ));
            }
        }
    }

    // Phase 2: move all staged binaries into live `bin_dir`.
    for name in &bin_names {
        let staged_path = stage_dir.join(name);
        let live = bin_dir.join(name);
        if let Err(err) = fs_ops.rename(&staged_path, &live) {
            return Err(abort_and_rollback(
                &mut journal,
                format!(
                    "install staged binary {} into {}: {err}",
                    staged_path.display(),
                    live.display()
                ),
            ));
        }
        journal.moved_to_live.push(name.clone());
        if let Err(err) = journal.write_fsynced(state_dir) {
            return Err(abort_and_rollback(
                &mut journal,
                format!("persist swap journal after installing {name}: {err}"),
            ));
        }
    }

    let _ = fs_ops.remove_dir_all(&stage_dir);
    journal.phase = JournalPhase::Verifying;
    if let Err(err) = journal.write_fsynced(state_dir) {
        return Err(abort_and_rollback(
            &mut journal,
            format!("persist verifying journal: {err}"),
        ));
    }

    let _ = stage_dir;
    let moved_to_quarantine = journal.moved_to_quarantine.clone();
    Ok(SwappedTransaction {
        tx_id,
        quarantine_dir,
        installed_binaries: bin_names,
        moved_to_quarantine,
        observed_version,
        journal,
    })
}

/// Idempotent, state-based rollback driven by the write-ahead [`UpdateJournal`] (`fable-06`,
/// `astra-07`, `astra-08`).
///
/// Safe to re-run after an interrupted or partially-failed rollback: never deletes an already-
/// restored original binary when its quarantine copy has already been moved back.
///
/// # Errors
/// Returns `CliError::Io` if any quarantined binary cannot be moved back into place.
pub fn rollback_journaled_binaries(
    journal: &UpdateJournal,
    fs_ops: &dyn FsOps,
) -> Result<(), CliError> {
    let bin_dir = &journal.bin_dir;
    let stage_dir = &journal.stage_dir;
    let quarantine_dir = &journal.quarantine_dir;

    let rollback_trash = bin_dir
        .join(QUARANTINE_ROOT_NAME)
        .join(format!("rollback-{}", next_tx_id()));
    let _ = fs_ops.create_dir_all(&rollback_trash);
    let _ = write_quarantine_marker(&rollback_trash, "rollback-trash", fs_ops);

    let pre_set: BTreeSet<&str> = if !journal.pre_existing.is_empty() {
        journal.pre_existing.iter().map(String::as_str).collect()
    } else {
        journal
            .moved_to_quarantine
            .iter()
            .map(String::as_str)
            .collect()
    };

    // Union of all binaries touched or planned in this transaction so even a crash between rename
    // and journal fsync recovers every file (`fable-06`).
    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for n in &journal.binaries {
        all_names.insert(n.as_str());
    }
    for n in &journal.moved_to_quarantine {
        all_names.insert(n.as_str());
    }
    for n in &journal.moved_to_live {
        all_names.insert(n.as_str());
    }

    let mut first_err: Option<CliError> = None;
    for name in all_names {
        let live = bin_dir.join(name);
        let quarantined = quarantine_dir.join(name);
        if fs_ops.exists(&quarantined) {
            // Original is still in quarantine -> displace live (new binary) if present, then restore.
            if fs_ops.exists(&live) {
                let displaced = if journal.kind == JournalKind::ExplicitRollback {
                    // During an explicit rollback, `live` holds a binary moved out of
                    // `stage_dir` (`previous_quarantine_dir`); never discard it into trash or
                    // unlink it if returning it to `stage_dir` fails.
                    fs_ops.exists(stage_dir) && fs_ops.rename(&live, &stage_dir.join(name)).is_ok()
                } else {
                    (fs_ops.exists(stage_dir)
                        && fs_ops.rename(&live, &stage_dir.join(name)).is_ok())
                        || fs_ops.rename(&live, &rollback_trash.join(name)).is_ok()
                        || fs_ops.remove_file(&live).is_ok()
                };
                if !displaced && first_err.is_none() {
                    first_err = Some(CliError::Io(format!(
                        "could not displace {} before restoring from quarantine",
                        live.display()
                    )));
                    continue;
                }
            }
            if let Err(err) = fs_ops.rename(&quarantined, &live)
                && first_err.is_none()
            {
                first_err = Some(CliError::Io(format!(
                    "restore {} from {}: {err}",
                    live.display(),
                    quarantined.display()
                )));
            }
        } else if !pre_set.contains(name) && fs_ops.exists(&live) {
            // Binary did NOT exist in `bin_dir` before this transaction.
            // For `ExplicitRollback`, move it back to `stage_dir` (`previous_quarantine_dir`)
            // so the rollback source snapshot stays intact; for forward `Update`, remove/displace it.
            let res = if journal.kind == JournalKind::ExplicitRollback && fs_ops.exists(stage_dir) {
                fs_ops.rename(&live, &stage_dir.join(name))
            } else {
                fs_ops
                    .rename(&live, &rollback_trash.join(name))
                    .or_else(|_| fs_ops.remove_file(&live))
            };
            if let Err(err) = res
                && first_err.is_none()
            {
                first_err = Some(CliError::Io(format!(
                    "remove newly introduced binary {} during rollback: {err}",
                    live.display()
                )));
            }
        } else if pre_set.contains(name) && fs_ops.exists(&live) {
            // Quarantine copy no longer exists and `name` was pre-existing: either it was never
            // moved to quarantine OR an earlier rollback pass already restored it! Never delete it!
        }
    }

    let _ = fs_ops.remove_dir_all(&rollback_trash);
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Preflights that `previous_binaries` are non-empty, the quarantine root is not a symlink,
/// and every backup binary exists inside `previous_quarantine_dir` BEFORE stopping the running
/// daemon (`AST-053`).
///
/// # Errors
/// Fails when `previous_binaries` is empty, quarantine root is unsafe, or any backup file is missing.
pub fn preflight_explicit_rollback_backups(
    bin_dir: &Path,
    previous_quarantine_dir: &Path,
    previous_binaries: &[String],
    fs_ops: &dyn FsOps,
) -> Result<(), CliError> {
    if previous_binaries.is_empty() {
        return Err(CliError::Usage(
            "previous install receipt lists no binaries to roll back".into(),
        ));
    }
    ensure_quarantine_root_not_symlink(bin_dir)?;
    for name in previous_binaries {
        let src = previous_quarantine_dir.join(name);
        if !fs_ops.exists(&src) {
            return Err(CliError::Io(format!(
                "cannot roll back: previous binary {} is missing",
                src.display()
            )));
        }
    }
    Ok(())
}

/// Journaled rollback restoring the previous binary set recorded in `install.json` for
/// `agentchat update --rollback`, also moving aside any binaries added in `current_binaries` that
/// did not exist in `previous_binaries` (`astra-10`, `AST-010`).
///
/// # Errors
/// Fails when no previous quarantine snapshot exists or swap fails.
pub fn apply_explicit_rollback(
    state_dir: &Path,
    bin_dir: &Path,
    previous_quarantine_dir: &Path,
    previous_binaries: &[String],
    current_binaries: &[String],
    fs_ops: &dyn FsOps,
) -> Result<(String, PathBuf, Vec<String>, UpdateJournal), CliError> {
    preflight_explicit_rollback_backups(
        bin_dir,
        previous_quarantine_dir,
        previous_binaries,
        fs_ops,
    )?;

    let rollback_tx_id = next_tx_id();
    let displaced_dir = bin_dir.join(QUARANTINE_ROOT_NAME).join(&rollback_tx_id);
    fs_ops.create_dir_all(&displaced_dir).map_err(|e| {
        CliError::Io(format!(
            "create rollback quarantine {}: {e}",
            displaced_dir.display()
        ))
    })?;
    write_quarantine_marker(&displaced_dir, &rollback_tx_id, fs_ops)?;

    let mut all_to_displace: BTreeSet<String> = previous_binaries.iter().cloned().collect();
    for cur in current_binaries {
        all_to_displace.insert(cur.clone());
    }
    let all_names: Vec<String> = all_to_displace.into_iter().collect();
    let pre_existing: Vec<String> = all_names
        .iter()
        .filter(|n| fs_ops.exists(&bin_dir.join(n)))
        .cloned()
        .collect();

    let mut journal = UpdateJournal {
        tx_id: rollback_tx_id.clone(),
        kind: JournalKind::ExplicitRollback,
        phase: JournalPhase::Swapping,
        bin_dir: bin_dir.to_path_buf(),
        stage_dir: previous_quarantine_dir.to_path_buf(),
        quarantine_dir: displaced_dir.clone(),
        target_version: None,
        previous_version: None,
        binaries: all_names.clone(),
        pre_existing,
        pre_hashes: BTreeMap::new(),
        new_hashes: BTreeMap::new(),
        moved_to_quarantine: Vec::new(),
        moved_to_live: Vec::new(),
    };
    journal.write_fsynced(state_dir)?;

    let abort_explicit_rollback = |journal: &mut UpdateJournal, err_msg: String| -> CliError {
        journal.phase = JournalPhase::RollingBack;
        let _ = journal.write_fsynced(state_dir);
        match rollback_journaled_binaries(journal, fs_ops) {
            Ok(()) => {
                // Only delete displaced_dir and journal once EVERY pre-existing binary was restored!
                let _ = fs_ops.remove_dir_all(&journal.quarantine_dir);
                UpdateJournal::remove(state_dir);
                CliError::Io(format!(
                    "{err_msg} (original binaries were restored cleanly)"
                ))
            }
            Err(rb_err) => {
                // Preserve displaced_dir AND update.journal on compensation error (`AST-010`).
                CliError::Io(format!(
                    "{err_msg} (compensation also failed: {rb_err}; displaced binaries and journal preserved for recovery)"
                ))
            }
        }
    };

    for name in &all_names {
        let live = bin_dir.join(name);
        if fs_ops.exists(&live) {
            if let Err(err) = fs_ops.rename(&live, &displaced_dir.join(name)) {
                return Err(abort_explicit_rollback(
                    &mut journal,
                    format!(
                        "move current binary {} aside during rollback: {err}",
                        live.display()
                    ),
                ));
            }
            journal.moved_to_quarantine.push(name.clone());
            let _ = journal.write_fsynced(state_dir);
        }
    }

    let mut restored = Vec::new();
    for name in previous_binaries {
        let src = previous_quarantine_dir.join(name);
        let live = bin_dir.join(name);
        if let Err(err) = fs_ops.rename(&src, &live) {
            return Err(abort_explicit_rollback(
                &mut journal,
                format!("restore {} from {}: {err}", live.display(), src.display()),
            ));
        }
        restored.push(name.clone());
        journal.moved_to_live.push(name.clone());
        let _ = journal.write_fsynced(state_dir);
    }

    journal.phase = JournalPhase::Verifying;
    let _ = journal.write_fsynced(state_dir);
    Ok((rollback_tx_id, displaced_dir, restored, journal))
}

/// Verifies a quarantine GC candidate is a real non-symlink `tx-*` / `rollback-tx-*` directory
/// strictly contained within a real non-symlink `<bin_dir>/.agentchat-old` directory and stamped
/// with our `.agentchat-tx` ownership marker (`astra-05`).
fn is_safe_quarantine_gc_candidate(bin_dir: &Path, root: &Path, name: &str) -> bool {
    if !(name.starts_with("tx-") || name.starts_with("rollback-tx-")) {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return false;
    }
    let Ok(root_lstat) = fs::symlink_metadata(root) else {
        return false;
    };
    if root_lstat.file_type().is_symlink() || !root_lstat.is_dir() {
        return false;
    }
    let candidate = root.join(name);
    let Ok(cand_lstat) = fs::symlink_metadata(&candidate) else {
        return false;
    };
    if cand_lstat.file_type().is_symlink() || !cand_lstat.is_dir() {
        return false;
    }
    let (Ok(canon_bin), Ok(canon_root), Ok(canon_cand)) = (
        fs::canonicalize(bin_dir),
        fs::canonicalize(root),
        fs::canonicalize(&candidate),
    ) else {
        return false;
    };
    if !canon_root.starts_with(&canon_bin) || !canon_cand.starts_with(&canon_root) {
        return false;
    }
    let marker = candidate.join(QUARANTINE_MARKER_FILE);
    let Ok(marker_lstat) = fs::symlink_metadata(&marker) else {
        return false;
    };
    if marker_lstat.file_type().is_symlink() || !marker_lstat.is_file() {
        return false;
    }
    true
}

/// Opportunistically removes unlocked historical quarantine directories under
/// `<bin_dir>/.agentchat-old/`, preserving any transaction IDs listed in `keep_tx_ids` and
/// refusing symlinks, untagged directories, or anything escaping `<bin_dir>/.agentchat-old` (`astra-05`).
pub fn gc_old_quarantines(bin_dir: &Path, keep_tx_ids: &[&str], fs_ops: &dyn FsOps) {
    let root = bin_dir.join(QUARANTINE_ROOT_NAME);
    let Ok(root_lstat) = fs::symlink_metadata(&root) else {
        return;
    };
    if root_lstat.file_type().is_symlink() || !root_lstat.is_dir() {
        return;
    }
    let Ok(entries) = fs_ops.read_dir_names(&root) else {
        return;
    };
    for name in entries {
        if keep_tx_ids.iter().any(|k| *k == name) {
            continue;
        }
        if !is_safe_quarantine_gc_candidate(bin_dir, &root, &name) {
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
/// to `chmod 0755` and propagates any failure. On macOS (`darwin`), also clears any
/// `com.apple.quarantine` extended attribute best-effort before `--version` smoke checks run.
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
    let copied = std::env::current_exe()
        .ok()
        .is_some_and(|exe| fs_ops.copy_permissions(&exe, staged).is_ok());
    if !copied {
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
    }
    if platform.os == "darwin" {
        let _ = Command::new("/usr/bin/xattr")
            .args(["-d", "com.apple.quarantine"])
            .arg(staged)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    Ok(())
}

/// Parses an exact `<bin> <version>` or `<version>` token from `--version` stdout using
/// [`ReleaseVersion::parse`] (never substring matching, fixing `0.12` vs `0.120`, `fable-22`).
///
/// # Errors
/// Returns `CliError::Io` when stdout does not contain a valid version token.
pub fn parse_smoke_version(stdout: &str, bin_stem: &str) -> Result<ReleaseVersion, CliError> {
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| CliError::Io(format!("empty `--version` output for `{bin_stem}`")))?;
    let tokens: Vec<&str> = first_line.split_whitespace().collect();
    match tokens.as_slice() {
        [ver] => ReleaseVersion::parse(ver),
        [prog, ver]
            if prog.eq_ignore_ascii_case(bin_stem)
                || prog
                    .strip_suffix(".exe")
                    .is_some_and(|s| s.eq_ignore_ascii_case(bin_stem)) =>
        {
            ReleaseVersion::parse(ver)
        }
        _ => Err(CliError::Io(format!(
            "unexpected `--version` output for `{bin_stem}`: `{first_line}`"
        ))),
    }
}

/// Smoke-checks staged `agentchat`, `agentchatd`, and `agentchat-mcp` (when present) via
/// `--version` before touching live binaries, requiring strict parsed version equality and
/// enforcing anti-downgrade even when metadata was absent (`fable-22`, `astra-15`, `astra-58`).
///
/// # Errors
/// Fails if any staged binary fails to execute, exits non-zero, prints an unexpected/mismatched
/// version, or attempts an unauthorized downgrade.
#[allow(
    clippy::too_many_arguments,
    reason = "smoke check validates expected, current, downgrade policy, and brand binary names"
)]
async fn smoke_check_staged_binaries(
    stage_dir: &Path,
    binaries: &[String],
    expected_version: Option<&ReleaseVersion>,
    current_version: Option<&ReleaseVersion>,
    allow_downgrade: bool,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
) -> Result<Option<ReleaseVersion>, CliError> {
    let cli_name = format!("{}{}", brand.bin_cli, platform.exe_suffix);
    let daemon_name = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let mcp_name = format!("{}{}", brand.bin_mcp, platform.exe_suffix);

    let mut targets = Vec::new();
    if binaries.iter().any(|b| b == &cli_name) {
        targets.push((cli_name, brand.bin_cli, true));
    }
    if binaries.iter().any(|b| b == &daemon_name) {
        targets.push((daemon_name, brand.bin_daemon, false));
    }
    if binaries.iter().any(|b| b == &mcp_name) {
        targets.push((mcp_name, brand.bin_mcp, false));
    }

    let legacy_010 = ReleaseVersion::parse("0.1.0").ok();
    let lockstep_cutoff = ReleaseVersion::parse("0.121").ok();
    // Historical `<= v0.120` binaries reported Cargo's workspace `0.1.0` instead of `version.txt`.
    // Permit `0.1.0` ONLY during an explicit `--allow-downgrade` targeting an identified historical
    // release `< 0.121` (`astra-59`); never accept arbitrary `0.1.0` binaries on upgrades or
    // unversioned installs.
    let verified_legacy_downgrade = allow_downgrade
        && expected_version
            .is_some_and(|want| lockstep_cutoff.as_ref().is_some_and(|cut| want < cut));
    let mut cli_observed: Option<ReleaseVersion> = None;

    for (bin_name, bin_stem, is_cli) in targets {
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
        let parsed = parse_smoke_version(stdout, bin_stem)?;
        let legacy_010_ok =
            verified_legacy_downgrade && legacy_010.as_ref().is_some_and(|v| &parsed == v);

        if let Some(want) = expected_version
            && &parsed != want
            && !legacy_010_ok
        {
            return Err(CliError::Io(format!(
                "pre-swap smoke check version mismatch for `{bin_name}`: expected `{}`, got `{}`",
                want.as_str(),
                parsed.as_str()
            )));
        }

        if is_cli {
            // Enforce anti-downgrade against the observed CLI version even when `version.txt` was
            // missing and `--force` was passed (`astra-15`, `astra-58`).
            let effective_cli_ver = if legacy_010_ok {
                expected_version.cloned().unwrap_or(parsed)
            } else {
                parsed
            };
            if let Some(cur) = current_version
                && &effective_cli_ver < cur
                && !allow_downgrade
            {
                return Err(CliError::Usage(format!(
                    "refusing downgrade from v{} to staged v{} (pass `--allow-downgrade` to install an older version)",
                    cur.as_str(),
                    effective_cli_ver.as_str()
                )));
            }
            cli_observed = Some(effective_cli_ver);
        } else if let Some(ref cli_ver) = cli_observed
            && &parsed != cli_ver
            && !legacy_010_ok
        {
            return Err(CliError::Io(format!(
                "pre-swap smoke check version mismatch across staged binaries: `{bin_name}` reported `{}` while CLI reported `{}`",
                parsed.as_str(),
                cli_ver.as_str()
            )));
        }
    }
    Ok(cli_observed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::ArchiveFormat;

    #[test]
    fn make_executable_handles_darwin_quarantine_strip_best_effort() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("agentchat");
        fs::write(&staged, "#!/bin/sh\necho 'agentchat 0.147'\n").unwrap();
        let darwin = PlatformTarget {
            os: "darwin",
            arch: "aarch64",
            exe_suffix: "",
            format: ArchiveFormat::TarGz,
        };
        make_executable(&staged, darwin, &RealFsOps).unwrap();
        let out = Command::new(&staged).output().unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "agentchat 0.147"
        );
    }
}
