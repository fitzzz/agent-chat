//! Private files and directories (`0700` directories, `0600` files) owned by the current user.

use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_platform_api::PlatformError;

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
}
