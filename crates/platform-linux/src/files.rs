//! Private files and directories (`0700` directories, `0600` files) owned by the current user.

use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::Path;

use agentchat_platform_api::PlatformError;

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
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io("create directory", dir, &e))?;
    let meta = std::fs::metadata(dir).map_err(|e| io("stat directory", dir, &e))?;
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
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io("create", &tmp, &e))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|e| io("write", &tmp, &e))?;
    std::fs::rename(&tmp, path).map_err(|e| io("rename", path, &e))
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
}
