//! Private files and directories (`0700` directories, `0600` files) owned by the current user.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::os::unix::io::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_platform_api::{PlatformError, PrivateFs, ReceivedFiles};
use agentchat_platform_portable::validate_safe_file_path;
use async_trait::async_trait;

use crate::command::CommandRunner;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const LINUX_O_NOFOLLOW: i32 = 0x0001_0000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const LINUX_O_NOFOLLOW: i32 = 0x0002_0000;
const LINUX_O_NONBLOCK: i32 = 0x0000_0800;
const LINUX_O_CLOEXEC: i32 = 0x0008_0000;
const LINUX_ELOOP: i32 = 40;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_path(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path
        .file_name()
        .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());
    let name = format!(".{stem}.tmp.{}.{seq}", std::process::id());
    match path.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

fn io(context: &str, path: &Path, e: &std::io::Error) -> PlatformError {
    PlatformError::Io(format!("{context} {}: {e}", path.display()))
}

/// Effective UID of this process (owner of `/proc/self`).
#[must_use]
pub fn current_euid() -> Option<u32> {
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Creates `dir` (and parents) and forces it to `0700`, refusing directories owned by another
/// user.
///
/// # Errors
/// I/O failures, or `PermissionDenied` when the directory belongs to someone else.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(PlatformError::PermissionDenied(format!(
            "{} must be a real directory, not a symlink",
            dir.display()
        )));
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io("create directory", dir, &e))?;
    let meta = std::fs::symlink_metadata(dir).map_err(|e| io("lstat directory", dir, &e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(PlatformError::PermissionDenied(format!(
            "{} must be a real directory, not a symlink",
            dir.display()
        )));
    }
    if let Some(uid) = current_euid()
        && meta.uid() != uid
    {
        return Err(PlatformError::PermissionDenied(format!(
            "{} is owned by uid {}, not {uid}",
            dir.display(),
            meta.uid()
        )));
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        std::fs::set_permissions(dir, Permissions::from_mode(0o700))
            .map_err(|e| io("chmod directory", dir, &e))?;
    }
    Ok(())
}

/// Atomically writes `contents` to `path` with mode `0600` inside a private parent directory.
///
/// # Errors
/// I/O failures.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp = unique_tmp_path(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io("create", &tmp, &e))?;
    if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io("write", &tmp, &e));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io("rename", path, &e));
    }
    Ok(())
}

/// Atomically writes a non-secret user config/desktop file (mode `0644`) without altering
/// permissions on shared XDG directories such as `~/.local/share/applications`.
///
/// # Errors
/// I/O failures.
pub fn write_user_file(path: &Path, contents: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io("create directory", parent, &e))?;
    }
    let tmp = unique_tmp_path(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| io("create", &tmp, &e))?;
    if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io("write", &tmp, &e));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io("rename", path, &e));
    }
    Ok(())
}

/// Fills `buf` from the kernel CSPRNG.
///
/// # Errors
/// Returns `Unsupported` if the OS source is unavailable.
pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    agentchat_platform_portable::fill_random(buf)
}

fn is_linux_pseudo_fs(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw == "/proc"
        || raw.starts_with("/proc/")
        || raw == "/dev"
        || raw.starts_with("/dev/")
        || raw == "/sys"
        || raw.starts_with("/sys/")
}

/// Linux [`PrivateFs`] enforcing kernel `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat().is_file()`,
/// `/proc`/`/dev`/`/sys` rejection, `0700` UID-verified directories, and `0400` quarantined files.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxPrivateFs;

impl PrivateFs for LinuxPrivateFs {
    fn open_regular_nofollow(&self, path: &Path) -> Result<File, PlatformError> {
        validate_safe_file_path(path)?;
        if is_linux_pseudo_fs(path) {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing pseudo-filesystem path {}",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(LINUX_O_NOFOLLOW | LINUX_O_NONBLOCK | LINUX_O_CLOEXEC)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(LINUX_ELOOP) {
                    PlatformError::PermissionDenied(format!(
                        "{} must not be a symlink",
                        path.display()
                    ))
                } else if e.kind() == std::io::ErrorKind::NotFound {
                    PlatformError::NotFound(format!("open {}: {e}", path.display()))
                } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                    PlatformError::PermissionDenied(format!("open {}: {e}", path.display()))
                } else {
                    io("open", path, &e)
                }
            })?;
        let meta = file.metadata().map_err(|e| io("fstat", path, &e))?;
        if !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} is not a regular file (FIFO, socket, device, or directory refused)",
                path.display()
            )));
        }
        // Resolve the opened fd's real kernel path via `/proc/self/fd/<fd>` (100% safe Rust,
        // Opus P1-1) so a concurrent parent-directory symlink swap is caught before any read.
        let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
        if let Ok(fd_path) = std::fs::read_link(&fd_link) {
            if is_linux_pseudo_fs(&fd_path) {
                return Err(PlatformError::PermissionDenied(format!(
                    "refusing pseudo-filesystem target {}",
                    fd_path.display()
                )));
            }
            if let Ok(lmeta) = std::fs::symlink_metadata(path)
                && (lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino())
            {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} changed concurrently during open",
                    path.display()
                )));
            }
        } else if let Ok(canon) = std::fs::canonicalize(path)
            && is_linux_pseudo_fs(&canon)
        {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing pseudo-filesystem target {}",
                canon.display()
            )));
        }
        Ok(file)
    }

    fn ensure_private_dir(&self, dir: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(dir)?;
        ensure_private_dir(dir)
    }

    fn write_readonly_quarantine_file(
        &self,
        path: &Path,
        bytes: &[u8],
        _mark_untrusted: bool,
    ) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must not be a symlink",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let tmp = unique_tmp_path(path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| io("create", &tmp, &e))?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("write", &tmp, &e));
        }
        if let Err(e) = file.set_permissions(Permissions::from_mode(0o400)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("chmod 0400", &tmp, &e));
        }
        drop(file);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("rename", path, &e));
        }
        Ok(())
    }

    fn remove_file_if_exists(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io("remove", path, &e)),
        }
    }

    fn opened_file_identity(&self, file: &File) -> (Option<PathBuf>, Option<(u64, u64)>) {
        let real_path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok();
        let dev_ino = file.metadata().ok().map(|m| (m.dev(), m.ino()));
        (real_path, dev_ino)
    }

    fn path_file_identity(&self, path: &Path) -> Option<(u64, u64)> {
        std::fs::symlink_metadata(path)
            .ok()
            .map(|m| (m.dev(), m.ino()))
    }

    fn create_private_file(&self, path: &Path) -> Result<File, PlatformError> {
        validate_safe_file_path(path)?;
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC)
            .open(path)
            .map_err(|e| io("create", path, &e))
    }
}

/// Linux [`ReceivedFiles`] launching viewers via `xdg-open` and enforcing `0400` non-executable
/// permissions as the Linux untrusted-file marker.
#[derive(Clone)]
pub struct LinuxReceivedFiles {
    runner: Arc<dyn CommandRunner>,
}

impl std::fmt::Debug for LinuxReceivedFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxReceivedFiles").finish_non_exhaustive()
    }
}

impl LinuxReceivedFiles {
    #[must_use]
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }
}

#[async_trait]
impl ReceivedFiles for LinuxReceivedFiles {
    async fn open_viewer(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file",
                path.display()
            )));
        }
        let arg = path.to_string_lossy().into_owned();
        self.runner.spawn("xdg-open", &[arg]).await
    }

    async fn reveal_in_folder(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let parent = path.parent().unwrap_or(path);
        let arg = parent.to_string_lossy().into_owned();
        self.runner.spawn("xdg-open", &[arg]).await
    }

    fn apply_untrusted_marker(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC)
            .open(path)
            .map_err(|e| io("open", path, &e))?;
        file.set_permissions(Permissions::from_mode(0o400))
            .map_err(|e| io("chmod 0400", path, &e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_dir_and_file_modes() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("a/b");
        ensure_private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = dir.join("token.json");
        write_private_file(&file, b"one").unwrap();
        write_private_file(&file, b"two").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(current_euid().is_some());
    }

    #[test]
    fn ensure_private_dir_rejects_symlinks_without_chmodding_target() {
        let root = tempfile::tempdir().unwrap();
        let real_dir = root.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        std::fs::set_permissions(&real_dir, Permissions::from_mode(0o755)).unwrap();
        let link_dir = root.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let err = ensure_private_dir(&link_dir).unwrap_err();
        assert!(matches!(err, PlatformError::PermissionDenied(_)));
        assert_eq!(
            std::fs::metadata(&real_dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "symlink target permissions must remain untouched"
        );
    }

    #[test]
    fn linux_private_fs_enforces_nofollow_fifo_permissions_and_unc_rejection() {
        use std::io::Read as _;

        let root = tempfile::tempdir().unwrap();
        let fs = LinuxPrivateFs;

        // 0700 private dir & 0400 read-only quarantined file.
        let pdir = root.path().join("vault/view");
        fs.ensure_private_dir(&pdir).unwrap();
        assert_eq!(
            std::fs::metadata(&pdir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let qfile = pdir.join("00.png");
        fs.write_readonly_quarantine_file(&qfile, b"exact-bytes", true)
            .unwrap();
        assert_eq!(
            std::fs::metadata(&qfile).unwrap().permissions().mode() & 0o777,
            0o400
        );

        // Regular file opens cleanly via O_NOFOLLOW.
        let mut opened = fs.open_regular_nofollow(&qfile).unwrap();
        let mut buf = Vec::new();
        opened.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"exact-bytes");

        // Symlink is rejected (O_NOFOLLOW -> ELOOP -> PermissionDenied).
        let link = root.path().join("symlink.png");
        std::os::unix::fs::symlink(&qfile, &link).unwrap();
        assert!(matches!(
            fs.open_regular_nofollow(&link),
            Err(PlatformError::PermissionDenied(_))
        ));

        // FIFO is rejected immediately without blocking (O_NONBLOCK + !is_file()).
        let fifo = root.path().join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(
            fs.open_regular_nofollow(&fifo),
            Err(PlatformError::PermissionDenied(_))
        ));

        // Directory, /proc/*, /dev/*, and Windows UNC paths are rejected.
        assert!(matches!(
            fs.open_regular_nofollow(&pdir),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert!(matches!(
            fs.open_regular_nofollow(Path::new("/proc/self/cmdline")),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert!(matches!(
            fs.open_regular_nofollow(Path::new("/dev/null")),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert!(matches!(
            fs.open_regular_nofollow(Path::new(r"\\attacker\share\file.txt")),
            Err(PlatformError::PermissionDenied(_))
        ));

        // Removing a 0400 file succeeds and removing missing file is Ok.
        fs.remove_file_if_exists(&qfile).unwrap();
        assert!(!qfile.exists());
        fs.remove_file_if_exists(&qfile).unwrap();
    }

    #[tokio::test]
    async fn linux_received_files_launches_xdg_open_and_marks_0400() {
        use crate::command::fake::FakeRunner;

        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("report.pdf");
        std::fs::write(&file, b"%PDF-1.7").unwrap();
        std::fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();

        let runner = Arc::new(FakeRunner::with(&["xdg-open"]));
        let received = LinuxReceivedFiles::new(Arc::clone(&runner) as Arc<dyn CommandRunner>);

        received.apply_untrusted_marker(&file).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o400
        );

        received.open_viewer(&file).await.unwrap();
        received.reveal_in_folder(&file).await.unwrap();
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "xdg-open");
        assert_eq!(calls[0].1, vec![file.to_string_lossy().into_owned()]);
        assert_eq!(calls[1].0, "xdg-open");
        assert_eq!(calls[1].1, vec![root.path().to_string_lossy().into_owned()]);
    }
}
