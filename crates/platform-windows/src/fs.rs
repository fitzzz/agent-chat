//! Windows [`PrivateFs`] (UNC/device path rejection, `FILE_FLAG_OPEN_REPARSE_POINT` +
//! `FILE_ATTRIBUTE_REPARSE_POINT` & disk-file checks, current-user-SID owner-only DACL — never
//! `S-1-5-32-544` Administrators — and `FILE_ATTRIBUTE_READONLY` + NTFS `Zone.Identifier` ADS)
//! and [`ReceivedFiles`] (`ShellExecuteW` via `open`, `explorer.exe /select,`).

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use agentchat_platform_api::{PlatformError, PrivateFs, ReceivedFiles};
use agentchat_platform_portable::validate_safe_file_path;
use async_trait::async_trait;

use crate::unique_tmp_path;

/// NTFS Mark-of-the-Web Alternate Data Stream payload (`ZoneId=3` = Internet zone).
pub const ZONE_IDENTIFIER_PAYLOAD: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const ADMINISTRATORS_WELL_KNOWN_SID: &str = "S-1-5-32-544";

#[cfg(unix)]
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const UNIX_O_NOFOLLOW: i32 = 0x0001_0000;
#[cfg(unix)]
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = 0x0000_0800;
#[cfg(unix)]
const UNIX_O_CLOEXEC: i32 = 0x0008_0000;
#[cfg(unix)]
const UNIX_ELOOP: i32 = 40;

fn io(context: &str, path: &Path, e: &std::io::Error) -> PlatformError {
    if e.kind() == std::io::ErrorKind::NotFound {
        PlatformError::NotFound(format!("{context} {}: {e}", path.display()))
    } else if e.kind() == std::io::ErrorKind::PermissionDenied {
        PlatformError::PermissionDenied(format!("{context} {}: {e}", path.display()))
    } else {
        PlatformError::Io(format!("{context} {}: {e}", path.display()))
    }
}

/// Parses the SID column from `whoami /user /fo csv /nh` output (`"DOMAIN\user","S-1-5-21-..."`),
/// refusing malformed strings and the built-in `S-1-5-32-544` Administrators group SID.
#[must_use]
pub fn parse_current_user_sid_csv(csv_line: &str) -> Option<String> {
    let line = csv_line.lines().find(|l| !l.trim().is_empty())?.trim();
    let (_, second) = line.rsplit_once(',')?;
    let sid = second.trim().trim_matches('"').trim();
    if !sid.starts_with("S-1-") || sid.eq_ignore_ascii_case("S-1-5-32-544") {
        return None;
    }
    if sid
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
    {
        Some(sid.to_string())
    } else {
        None
    }
}

/// Constructs the NTFS `Zone.Identifier` Alternate Data Stream path for `path`.
#[must_use]
pub fn zone_identifier_stream_path(path: &Path) -> std::ffi::OsString {
    let mut os = path.as_os_str().to_os_string();
    os.push(":Zone.Identifier");
    os
}

#[cfg(windows)]
fn resolve_current_user_sid() -> Result<String, PlatformError> {
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| PlatformError::Io(format!("whoami /user: {e}")))?;
    if !out.status.success() {
        return Err(PlatformError::PermissionDenied(format!(
            "whoami /user failed with {}",
            out.status
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = parse_current_user_sid_csv(&text).ok_or_else(|| {
        PlatformError::PermissionDenied("unable to parse current user token SID".to_string())
    })?;
    if sid.eq_ignore_ascii_case(ADMINISTRATORS_WELL_KNOWN_SID) {
        return Err(PlatformError::PermissionDenied(
            "refusing Administrators group SID for private directory DACL".to_string(),
        ));
    }
    Ok(sid)
}

#[cfg(windows)]
fn apply_owner_only_dacl(dir: &Path) -> Result<(), PlatformError> {
    let sid = resolve_current_user_sid()?;
    let grant = format!("*{sid}:(OI)(CI)F");
    let status = std::process::Command::new("icacls")
        .arg(dir)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| io("icacls", dir, &e))?;
    if !status.success() {
        return Err(PlatformError::PermissionDenied(format!(
            "icacls failed for {} with {status}",
            dir.display()
        )));
    }
    Ok(())
}

fn write_zone_identifier(path: &Path) -> Result<(), PlatformError> {
    #[cfg(windows)]
    {
        let ads = zone_identifier_stream_path(path);
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&ads)
            .map_err(|e| io("write Zone.Identifier", path, &e))?;
        f.write_all(ZONE_IDENTIFIER_PAYLOAD)
            .and_then(|()| f.sync_all())
            .map_err(|e| io("write Zone.Identifier", path, &e))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

const RESERVED_WINDOWS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
    "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9",
];

fn validate_windows_file_path(path: &Path) -> Result<(), PlatformError> {
    validate_safe_file_path(path)?;
    let raw = path.to_string_lossy();
    for seg in raw.split(['/', '\\']) {
        let stem = seg.split('.').next().unwrap_or(seg).trim_end();
        if RESERVED_WINDOWS_DEVICES
            .iter()
            .any(|dev| stem.eq_ignore_ascii_case(dev))
        {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing reserved Windows device path component `{seg}` in {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Windows [`PrivateFs`] implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsPrivateFs;

impl PrivateFs for WindowsPrivateFs {
    fn open_regular_nofollow(&self, path: &Path) -> Result<File, PlatformError> {
        validate_windows_file_path(path)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

            let file = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map_err(|e| io("open", path, &e))?;
            let meta = file.metadata().map_err(|e| io("stat", path, &e))?;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} is a reparse point / symlink",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} is not a regular disk file",
                    path.display()
                )));
            }
            if let Ok(lmeta) = std::fs::symlink_metadata(path)
                && ((lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || lmeta.file_size() != meta.file_size())
            {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} changed concurrently during open",
                    path.display()
                )));
            }
            Ok(file)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;

            let file = OpenOptions::new()
                .read(true)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK | UNIX_O_CLOEXEC)
                .open(path)
                .map_err(|e| {
                    if e.raw_os_error() == Some(UNIX_ELOOP) {
                        PlatformError::PermissionDenied(format!(
                            "{} must not be a symlink",
                            path.display()
                        ))
                    } else {
                        io("open", path, &e)
                    }
                })?;
            let meta = file.metadata().map_err(|e| io("fstat", path, &e))?;
            if !meta.file_type().is_file() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            Ok(file)
        }
    }

    fn ensure_private_dir(&self, dir: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(dir)?;
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} must be a real directory, not a symlink",
                    dir.display()
                )));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt as _;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(PlatformError::PermissionDenied(format!(
                        "{} must not be a reparse point",
                        dir.display()
                    )));
                }
            }
        }
        #[cfg(windows)]
        {
            std::fs::create_dir_all(dir).map_err(|e| io("create directory", dir, &e))?;
            apply_owner_only_dacl(dir)?;
            Ok(())
        }
        #[cfg(unix)]
        {
            use std::fs::{DirBuilder, Permissions};
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| io("create directory", dir, &e))?;
            let meta =
                std::fs::symlink_metadata(dir).map_err(|e| io("lstat directory", dir, &e))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} must be a real directory",
                    dir.display()
                )));
            }
            if meta.permissions().mode() & 0o777 != 0o700 {
                std::fs::set_permissions(dir, Permissions::from_mode(0o700))
                    .map_err(|e| io("chmod directory", dir, &e))?;
            }
            Ok(())
        }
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
            self.ensure_private_dir(parent)?;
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
        drop(file);
        if mark_untrusted && let Err(e) = write_zone_identifier(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt as _;

            if let Err(e) = std::fs::set_permissions(&tmp, Permissions::from_mode(0o400)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(io("chmod 0400", &tmp, &e));
            }
        }
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&tmp)
                .map_err(|e| io("stat", &tmp, &e))?
                .permissions();
            perms.set_readonly(true);
            if let Err(e) = std::fs::set_permissions(&tmp, perms) {
                let _ = self.remove_file_if_exists(&tmp);
                return Err(io("set readonly", &tmp, &e));
            }
            if path.exists() {
                let _ = self.remove_file_if_exists(path);
            }
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = self.remove_file_if_exists(&tmp);
            return Err(io("rename", path, &e));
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
                        reason = "clearing FILE_ATTRIBUTE_READONLY before deleting an owned quarantine file"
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

    fn create_private_file(&self, path: &Path) -> Result<File, PlatformError> {
        validate_safe_file_path(path)?;
        if let Some(parent) = path.parent() {
            self.ensure_private_dir(parent)?;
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

/// Windows [`ReceivedFiles`] (`ShellExecuteW` via `open`, `explorer.exe /select,`, and NTFS
/// `Zone.Identifier` ADS).
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsReceivedFiles;

#[async_trait]
impl ReceivedFiles for WindowsReceivedFiles {
    async fn open_viewer(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| io("lstat", path, &e))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file",
                path.display()
            )));
        }
        open::that_detached(path).map_err(|e| io("ShellExecuteW", path, &e))
    }

    async fn reveal_in_folder(&self, path: &Path) -> Result<(), PlatformError> {
        validate_safe_file_path(path)?;
        #[cfg(windows)]
        {
            let select_arg = format!("/select,{}", path.display());
            std::process::Command::new("explorer.exe")
                .arg(select_arg)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map(|_| ())
                .map_err(|e| io("explorer.exe /select", path, &e))
        }
        #[cfg(not(windows))]
        {
            let parent = path.parent().unwrap_or(path);
            open::that_detached(parent).map_err(|e| io("reveal folder", parent, &e))
        }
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
        #[cfg(windows)]
        {
            let was_readonly = meta.permissions().readonly();
            if was_readonly {
                let mut perms = meta.permissions();
                #[allow(
                    clippy::permissions_set_readonly_false,
                    reason = "temporarily clearing readonly flag to write NTFS Zone.Identifier ADS"
                )]
                perms.set_readonly(false);
                std::fs::set_permissions(path, perms)
                    .map_err(|e| io("clear readonly", path, &e))?;
            }
            let res = write_zone_identifier(path);
            if was_readonly {
                let mut perms = std::fs::metadata(path)
                    .map_err(|e| io("stat", path, &e))?
                    .permissions();
                perms.set_readonly(true);
                let _ = std::fs::set_permissions(path, perms);
            }
            res
        }
        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt as _;

            std::fs::set_permissions(path, Permissions::from_mode(0o400))
                .map_err(|e| io("chmod 0400", path, &e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_sid_parser_rejects_administrators_sid() {
        assert_eq!(
            parse_current_user_sid_csv("\"DESKTOP\\Alice\",\"S-1-5-21-123456-7890-1001\"\r\n"),
            Some("S-1-5-21-123456-7890-1001".to_string())
        );
        assert_eq!(
            parse_current_user_sid_csv("\"BUILTIN\\Administrators\",\"S-1-5-32-544\"\r\n"),
            None
        );
        assert_eq!(parse_current_user_sid_csv("malformed"), None);
    }

    #[test]
    fn zone_identifier_stream_path_appends_ads_suffix() {
        let ads = zone_identifier_stream_path(Path::new(r"C:\Users\Alice\view.png"));
        assert_eq!(
            ads.to_string_lossy(),
            r"C:\Users\Alice\view.png:Zone.Identifier"
        );
    }

    #[test]
    fn windows_private_fs_rejects_unc_and_device_paths() {
        let fs = WindowsPrivateFs;
        assert!(matches!(
            fs.open_regular_nofollow(Path::new(r"\\attacker.example\share\secret.txt")),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert!(matches!(
            fs.open_regular_nofollow(Path::new(r"\\.\PhysicalDrive0")),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert!(matches!(
            fs.open_regular_nofollow(Path::new("C:/tmp/CON.txt")),
            Err(PlatformError::PermissionDenied(_))
        ));
    }
}
