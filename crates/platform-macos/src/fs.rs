//! macOS [`PrivateFs`] (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `0700` dir, `0400` file,
//! `com.apple.quarantine` xattr) and [`ReceivedFiles`] (`open`, `open -R`).

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use agentchat_platform_api::{PlatformError, PrivateFs, ReceivedFiles};
use agentchat_platform_portable::validate_safe_file_path;
use async_trait::async_trait;

use crate::{ensure_private_dir, io, unique_tmp_path};

#[cfg(target_os = "macos")]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "macos")]
const UNIX_O_CLOEXEC: i32 = 0x0100_0000;
#[cfg(target_os = "macos")]
const UNIX_ELOOP: i32 = 62;

#[cfg(all(unix, not(target_os = "macos")))]
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const UNIX_O_NOFOLLOW: i32 = 0x0001_0000;
#[cfg(all(unix, not(target_os = "macos")))]
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_O_NONBLOCK: i32 = 0x0000_0800;
#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_O_CLOEXEC: i32 = 0x0008_0000;
#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_ELOOP: i32 = 40;

const MACOS_QUARANTINE_XATTR: &str = "com.apple.quarantine";
const MACOS_QUARANTINE_VALUE: &str = "0081;00000000;AgentChat;";

fn is_pseudo_fs(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw == "/dev" || raw.starts_with("/dev/") || raw == "/proc" || raw.starts_with("/proc/")
}

fn apply_macos_quarantine_xattr(path: &Path) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("/usr/bin/xattr")
            .args(["-w", MACOS_QUARANTINE_XATTR, MACOS_QUARANTINE_VALUE])
            .arg(path)
            .status()
            .map_err(|e| io("xattr", path, &e))?;
        if !status.success() {
            return Err(PlatformError::Io(format!(
                "xattr -w {MACOS_QUARANTINE_XATTR} {} exited with {status}",
                path.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, MACOS_QUARANTINE_XATTR, MACOS_QUARANTINE_VALUE);
        Ok(())
    }
}

/// macOS [`PrivateFs`] implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacosPrivateFs;

impl PrivateFs for MacosPrivateFs {
    fn open_regular_nofollow(&self, path: &Path) -> Result<File, PlatformError> {
        validate_safe_file_path(path)?;
        if is_pseudo_fs(path) {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing pseudo-filesystem path {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;

            OpenOptions::new()
                .read(true)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK | UNIX_O_CLOEXEC)
                .open(path)
                .map_err(|e| {
                    if e.raw_os_error() == Some(UNIX_ELOOP) {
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
                })?
        };
        #[cfg(not(unix))]
        let file = {
            let lmeta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
            if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} must be a regular file",
                    path.display()
                )));
            }
            File::open(path).map_err(|e| io("open", path, &e))?
        };
        let meta = file.metadata().map_err(|e| io("fstat", path, &e))?;
        if !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if let Ok(lmeta) = std::fs::symlink_metadata(path)
                && (lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino())
            {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} changed concurrently during open",
                    path.display()
                )));
            }
        }
        if let Ok(canon) = std::fs::canonicalize(path)
            && is_pseudo_fs(&canon)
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
        mark_untrusted: bool,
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
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|e| io("create", &tmp, &e))?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("write", &tmp, &e));
        }
        if mark_untrusted && let Err(e) = apply_macos_quarantine_xattr(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt as _;

            if let Err(e) = file.set_permissions(Permissions::from_mode(0o400)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(io("chmod 0400", &tmp, &e));
            }
        }
        #[cfg(not(unix))]
        {
            let mut perms = file
                .metadata()
                .map_err(|e| io("stat", &tmp, &e))?
                .permissions();
            perms.set_readonly(true);
            if let Err(e) = file.set_permissions(perms) {
                let _ = std::fs::remove_file(&tmp);
                return Err(io("set readonly", &tmp, &e));
            }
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

    fn opened_file_identity(
        &self,
        file: &File,
    ) -> (Option<std::path::PathBuf>, Option<(u64, u64)>) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let dev_ino = file.metadata().ok().map(|m| (m.dev(), m.ino()));
            (None, dev_ino)
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            (None, None)
        }
    }

    fn path_file_identity(&self, path: &Path) -> Option<(u64, u64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(path)
                .ok()
                .map(|m| (m.dev(), m.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }

    fn create_private_file(&self, path: &Path) -> Result<File, PlatformError> {
        validate_safe_file_path(path)?;
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_CLOEXEC);
        }
        opts.open(path).map_err(|e| io("create", path, &e))
    }
}

/// macOS [`ReceivedFiles`] (`open`, `open -R`, `com.apple.quarantine` xattr).
#[derive(Clone, Copy, Debug, Default)]
pub struct MacosReceivedFiles;

#[async_trait]
impl ReceivedFiles for MacosReceivedFiles {
    async fn open_viewer(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file",
                path.display()
            )));
        }
        Command::new("/usr/bin/open")
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| io("open", path, &e))
    }

    async fn reveal_in_folder(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        Command::new("/usr/bin/open")
            .arg("-R")
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| io("open -R", path, &e))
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
        apply_macos_quarantine_xattr(path)?;
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt as _;

            std::fs::set_permissions(path, Permissions::from_mode(0o400))
                .map_err(|e| io("chmod 0400", path, &e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_private_fs_rejects_symlinks_unc_and_enforces_0700_0400() {
        let root = tempfile::tempdir().unwrap();
        let fs = MacosPrivateFs;
        let dir = root.path().join("vault");
        fs.ensure_private_dir(&dir).unwrap();
        let file = dir.join("00.png");
        fs.write_readonly_quarantine_file(&file, b"png-bytes", true)
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o400
            );
            let link = root.path().join("sym.png");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(matches!(
                fs.open_regular_nofollow(&link),
                Err(PlatformError::PermissionDenied(_))
            ));
        }
        assert!(matches!(
            fs.open_regular_nofollow(Path::new(r"\\attacker\share\x.txt")),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert!(matches!(
            fs.open_regular_nofollow(Path::new("/dev/null")),
            Err(PlatformError::PermissionDenied(_))
        ));
        fs.remove_file_if_exists(&file).unwrap();
        assert!(!file.exists());
    }
}
