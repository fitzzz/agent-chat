//! Portable private filesystem & received-file stand-ins shared across OS crates.
//!
//! Zero target-OS conditionals: OS crates (`platform-linux`, `platform-macos`,
//! `platform-windows`) override `PrivateFs` and `ReceivedFiles` with kernel-level
//! `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`, UID/SID ACL checks, and OS quarantine markers.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_platform_api::{PlatformError, PrivateFs, ReceivedFiles};
use async_trait::async_trait;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const RESERVED_WINDOWS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
    "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Rejects lexically unsafe attachment paths (empty, NUL, UNC network shares, Windows device
/// prefixes, and reserved Windows device names) before any filesystem call.
///
/// # Errors
/// Returns [`PlatformError::PermissionDenied`] when `path` matches a forbidden lexical pattern.
pub fn validate_safe_file_path(path: &Path) -> Result<(), PlatformError> {
    let raw = path.to_string_lossy();
    if raw.is_empty() {
        return Err(PlatformError::PermissionDenied(
            "path must not be empty".to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(PlatformError::PermissionDenied(
            "path must not contain NUL bytes".to_string(),
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(PlatformError::PermissionDenied(format!(
            "refusing UNC or device path: {}",
            path.display()
        )));
    }
    // Check every path component for reserved Windows device names (e.g. `CON`, `NUL.txt`).
    for seg in raw.split(['/', '\\']) {
        let stem = seg.split('.').next().unwrap_or(seg).trim_end();
        if RESERVED_WINDOWS_DEVICES
            .iter()
            .any(|dev| stem.eq_ignore_ascii_case(dev))
        {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing reserved device path component `{seg}` in {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn io(context: &str, path: &Path, e: &std::io::Error) -> PlatformError {
    if e.kind() == std::io::ErrorKind::NotFound {
        PlatformError::NotFound(format!("{context} {}: {e}", path.display()))
    } else if e.kind() == std::io::ErrorKind::PermissionDenied {
        PlatformError::PermissionDenied(format!("{context} {}: {e}", path.display()))
    } else {
        PlatformError::Io(format!("{context} {}: {e}", path.display()))
    }
}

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

/// Portable fallback [`PrivateFs`] used by [`crate::HeadlessPlatform`] when no OS-specific
/// implementation is installed.
#[derive(Clone, Copy, Debug, Default)]
pub struct PortablePrivateFs;

impl PrivateFs for PortablePrivateFs {
    fn open_regular_nofollow(&self, path: &Path) -> Result<File, PlatformError> {
        validate_safe_file_path(path)?;
        let lmeta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file, not a symlink or special file",
                path.display()
            )));
        }
        let file = File::open(path).map_err(|e| io("open", path, &e))?;
        let fmeta = file.metadata().map_err(|e| io("fstat", path, &e))?;
        if !fmeta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    fn ensure_private_dir(&self, dir: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(dir)?;
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a real directory, not a symlink",
                dir.display()
            )));
        }
        std::fs::create_dir_all(dir).map_err(|e| io("create directory", dir, &e))?;
        let meta = std::fs::symlink_metadata(dir).map_err(|e| io("lstat directory", dir, &e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a real directory, not a symlink",
                dir.display()
            )));
        }
        Ok(())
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
            self.ensure_private_dir(parent)?;
        }
        let tmp = unique_tmp_path(path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| io("create", &tmp, &e))?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("write", &tmp, &e));
        }
        let mut perms = file
            .metadata()
            .map_err(|e| io("stat", &tmp, &e))?
            .permissions();
        perms.set_readonly(true);
        if let Err(e) = file.set_permissions(perms) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("set readonly", &tmp, &e));
        }
        drop(file);
        if let Err(e) = std::fs::rename(&tmp, path) {
            // Handle replacing an existing read-only file on platforms that forbid overwriting it.
            let _ = self.remove_file_if_exists(path);
            if let Err(e2) = std::fs::rename(&tmp, path) {
                let _ = self.remove_file_if_exists(&tmp);
                return Err(io("rename", path, &e2).max_detail(&e));
            }
        }
        Ok(())
    }

    fn remove_file_if_exists(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if let Ok(meta) = std::fs::symlink_metadata(path)
                    && !meta.file_type().is_symlink()
                    && meta.permissions().readonly()
                {
                    let mut perms = meta.permissions();
                    #[allow(
                        clippy::permissions_set_readonly_false,
                        reason = "clearing readonly flag before unlinking a quarantined file we own"
                    )]
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(path, perms);
                    return match std::fs::remove_file(path) {
                        Ok(()) => Ok(()),
                        Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(e2) => Err(io("remove", path, &e2)),
                    };
                }
                Err(io("remove", path, &e))
            }
            Err(e) => Err(io("remove", path, &e)),
        }
    }
}

trait PlatformErrorExt {
    fn max_detail(self, _fallback: &std::io::Error) -> Self;
}

impl PlatformErrorExt for PlatformError {
    fn max_detail(self, _fallback: &std::io::Error) -> Self {
        self
    }
}

/// Portable fallback [`ReceivedFiles`] backed by the cross-platform `open` crate.
#[derive(Clone, Copy, Debug, Default)]
pub struct PortableReceivedFiles;

#[async_trait]
impl ReceivedFiles for PortableReceivedFiles {
    async fn open_viewer(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file",
                path.display()
            )));
        }
        open::that_detached(path).map_err(|e| io("open viewer", path, &e))
    }

    async fn reveal_in_folder(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let target = path.parent().unwrap_or(path);
        open::that_detached(target).map_err(|e| io("reveal folder", target, &e))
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
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms).map_err(|e| io("set readonly", path, &e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_path_validation_rejects_unc_nul_and_reserved_devices() {
        assert!(validate_safe_file_path(Path::new("")).is_err());
        assert!(validate_safe_file_path(Path::new("bad\0path")).is_err());
        assert!(validate_safe_file_path(Path::new(r"\\server\share\file.txt")).is_err());
        assert!(validate_safe_file_path(Path::new("//server/share/file.txt")).is_err());
        assert!(validate_safe_file_path(Path::new(r"\\?\C:\foo")).is_err());
        assert!(validate_safe_file_path(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(validate_safe_file_path(Path::new("C:/tmp/CON.txt")).is_err());
        assert!(validate_safe_file_path(Path::new("/tmp/NUL")).is_err());
        assert!(validate_safe_file_path(Path::new("/tmp/normal-file.png")).is_ok());
    }

    #[test]
    fn portable_private_fs_roundtrip_and_readonly_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let fs = PortablePrivateFs;
        let sub = dir.path().join("private");
        fs.ensure_private_dir(&sub).unwrap();
        let f = sub.join("view.txt");
        fs.write_readonly_quarantine_file(&f, b"hello", true)
            .unwrap();
        assert!(std::fs::metadata(&f).unwrap().permissions().readonly());
        let mut opened = fs.open_regular_nofollow(&f).unwrap();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut opened, &mut buf).unwrap();
        assert_eq!(buf, b"hello");
        fs.remove_file_if_exists(&f).unwrap();
        assert!(!f.exists());
        fs.remove_file_if_exists(&f).unwrap();
    }
}
