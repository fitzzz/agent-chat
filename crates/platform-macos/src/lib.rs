#![forbid(unsafe_code)]

//! First-class macOS peer platform crate.
//!
//! Composes `platform-portable` with macOS-specific socket placement, capability flags, and
//! Unix owner-only filesystem confinement (`0700` directories, `0600` secret/runtime/socket files):
//! - the daemon endpoint is placed in durable per-user private space (`<state_dir>/d.sock`,
//!   falling back to `$HOME/.ac/d<suffix>.sock` or `$TMPDIR/ac<suffix>/d.sock`) within Darwin's
//!   104-byte `sun_path` limit, and never in world-writable `/tmp` or `/var/tmp`;
//! - `FileSecretStore` writes and `write_private_file` enforce `0700` directories and atomic
//!   `0600` files on Unix;
//! - capability flags: no daemon-held Claude token, Codex control socket supported.
//!
//! Post-v1 native hooks (see `packaging/macos/README.md`): `NSStatusItem` tray,
//! `UNUserNotificationCenter`, Keychain secret store, `SMAppService` login item, Touch ID user
//! presence.

pub mod fs;
pub mod inspector;
#[cfg(unix)]
pub mod uds;

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_brand::Brand;
use agentchat_platform_api::{
    AppPaths as _, DaemonPlatform, Os, PlatformCapabilities, PlatformError, ShellPlatform,
};
use agentchat_platform_portable::{
    HeadlessPlatform, PortablePaths, current_user_id, headless_capabilities,
};

/// Darwin `sockaddr_un.sun_path` capacity (including the trailing NUL).
pub const SUN_PATH_MAX: usize = 104;
/// Budget we hold ourselves to, leaving headroom under [`SUN_PATH_MAX`] for NUL and lock suffixes.
pub const SOCKET_PATH_BUDGET: usize = 96;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// macOS capability flags.
#[must_use]
pub fn capabilities() -> PlatformCapabilities {
    headless_capabilities(Os::Macos)
}

/// Short per-user tag for socket directories: the sanitized user name, else a stable hash of the
/// home directory. Always 1..=16 ASCII alphanumerics.
#[must_use]
pub fn user_tag(user: Option<&str>, home: &str) -> String {
    let clean: String = user
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(16)
        .collect();
    if clean.is_empty() {
        // FNV-1a: stable, dependency-free, and only used to keep users apart.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in home.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    } else {
        clean
    }
}

fn normalized_str(path: &Path) -> Option<&str> {
    let raw = path.to_str()?;
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() && raw.starts_with('/') {
        Some("/")
    } else if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn is_shared_tmp_root(path: &Path) -> bool {
    let Some(s) = normalized_str(path) else {
        return false;
    };
    matches!(s, "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp")
}

fn is_world_writable_tmp(path: &Path) -> bool {
    let Some(s) = normalized_str(path) else {
        return false;
    };
    is_shared_tmp_root(path)
        || s.starts_with("/tmp/")
        || s.starts_with("/private/tmp/")
        || s.starts_with("/var/tmp/")
        || s.starts_with("/private/var/tmp/")
}

fn fits_darwin_sun_path(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    if s.is_empty() || s.contains('\0') || s.len() > SOCKET_PATH_BUDGET || s.len() >= SUN_PATH_MAX {
        return None;
    }
    Some(s.to_string())
}

fn short_suffix_digest(raw: &str) -> String {
    let hash = raw.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    format!("{hash:08x}")
}

fn safe_inline_suffix(suffix: &str) -> bool {
    !suffix.is_empty() && !suffix.contains(['/', '\\', '\0'])
}

/// Selects a per-user private daemon socket path within Darwin's 104-byte `sun_path` limit,
/// incorporating `instance_suffix` when falling back to shared per-user fallback directories.
///
/// Preference order:
/// 1. Durable per-user `state_dir` (already incorporates `AGENTCHAT_HOME` / `AGENTCHAT_PROFILE`):
///    `<state_dir>/d.sock`
/// 2. Durable per-user `home` directory: `<home>/.ac/d<short_suffix>.sock` (hashing long suffixes
///    to `d-h<8hex>.sock` when needed to stay within [`SOCKET_PATH_BUDGET`])
/// 3. Per-user `$TMPDIR` (launchd's private `/var/folders/.../T/` on macOS):
///    `<tmpdir>/ac<short_suffix>/d.sock` (or `ac-h<8hex>/d.sock` when needed)
///
/// World-writable `/tmp`, `/private/tmp`, `/var/tmp`, and `/private/var/tmp` are always rejected.
///
/// # Errors
/// Fails when no per-user private location fits within [`SOCKET_PATH_BUDGET`].
pub fn socket_path_for_instance(
    tmpdir: Option<&Path>,
    state_dir: &Path,
    home: Option<&Path>,
    instance_suffix: Option<&str>,
) -> Result<String, PlatformError> {
    let suffix = instance_suffix.filter(|s| !s.is_empty());

    // 1. Prefer durable `<state_dir>/d.sock` (immune to macOS dirhelper 3-day cleanup and
    //    Aqua-vs-SSH TMPDIR divergence; already namespaced by AGENTCHAT_HOME / AGENTCHAT_PROFILE).
    if !is_shared_tmp_root(state_dir)
        && let Some(candidate) = fits_darwin_sun_path(&state_dir.join("d.sock"))
    {
        return Ok(candidate);
    }

    // 2. Durable `<home>/.ac/d<short_suffix>.sock` fallback.
    if let Some(dir) = home.filter(|p| p.is_absolute() && !is_world_writable_tmp(p)) {
        let base = dir.join(".ac");
        match suffix {
            None => {
                if let Some(candidate) = fits_darwin_sun_path(&base.join("d.sock")) {
                    return Ok(candidate);
                }
            }
            Some(s) => {
                if safe_inline_suffix(s)
                    && let Some(candidate) = fits_darwin_sun_path(&base.join(format!("d{s}.sock")))
                {
                    return Ok(candidate);
                }
                let hashed = format!("d-h{}.sock", short_suffix_digest(s));
                if let Some(candidate) = fits_darwin_sun_path(&base.join(hashed)) {
                    return Ok(candidate);
                }
            }
        }
    }

    // 3. Per-user private `$TMPDIR/ac<short_suffix>/d.sock` last resort (never world-writable tmp).
    if let Some(dir) = tmpdir.filter(|p| p.is_absolute() && !is_world_writable_tmp(p)) {
        match suffix {
            None => {
                if let Some(candidate) = fits_darwin_sun_path(&dir.join("ac").join("d.sock")) {
                    return Ok(candidate);
                }
            }
            Some(s) => {
                if safe_inline_suffix(s)
                    && let Some(candidate) =
                        fits_darwin_sun_path(&dir.join(format!("ac{s}")).join("d.sock"))
                {
                    return Ok(candidate);
                }
                let hashed = format!("ac-h{}", short_suffix_digest(s));
                if let Some(candidate) = fits_darwin_sun_path(&dir.join(hashed).join("d.sock")) {
                    return Ok(candidate);
                }
            }
        }
    }

    Err(PlatformError::Io(format!(
        "no per-user private socket directory fits within Darwin's {SUN_PATH_MAX}-byte sun_path limit"
    )))
}

/// Selects a per-user private daemon socket path within Darwin's 104-byte `sun_path` limit
/// without an instance suffix. Equivalent to [`socket_path_for_instance`] with `None`.
///
/// # Errors
/// Fails when no per-user private location fits within [`SOCKET_PATH_BUDGET`].
pub fn socket_path(
    tmpdir: Option<&Path>,
    state_dir: &Path,
    home: Option<&Path>,
) -> Result<String, PlatformError> {
    socket_path_for_instance(tmpdir, state_dir, home, None)
}

fn io(context: &str, path: &Path, e: &std::io::Error) -> PlatformError {
    PlatformError::Io(format!("{context} {}: {e}", path.display()))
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

/// Creates `dir` (and missing parents) and enforces owner-only `0700` permissions on Unix,
/// refusing symlinks and directories owned by another user.
///
/// # Errors
/// Returns `PermissionDenied` on symlink or foreign-UID ownership, or `Io` on filesystem errors.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use std::fs::{DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must not be a symlink",
                dir.display()
            )));
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| io("create directory", dir, &e))?;
        let meta = std::fs::symlink_metadata(dir).map_err(|e| io("stat directory", dir, &e))?;
        if !meta.file_type().is_dir() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} is not a private directory",
                dir.display()
            )));
        }
        if let Some(expected_uid) = current_user_id().and_then(|s| s.parse::<u32>().ok())
            && meta.uid() != expected_uid
        {
            return Err(PlatformError::PermissionDenied(format!(
                "{} is owned by uid {}, not {expected_uid}",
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
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| io("create directory", dir, &e))
    }
}

/// Tightens a bound Unix-domain socket file to `0600`.
///
/// # Errors
/// Propagates I/O failures.
pub fn harden_socket_file(path: &Path) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(path, Permissions::from_mode(0o600))
            .map_err(|e| io("chmod socket", path, &e))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// The composed macOS platform (portable parts plus macOS socket confinement, owner-only file
/// permissions, and capability flags).
///
/// # Errors
/// Fails when the home directory cannot be determined or no private socket path fits in `sun_path`.
pub fn platform(brand: &Brand) -> Result<HeadlessPlatform, PlatformError> {
    let paths = PortablePaths::for_brand(brand)?;
    let tmpdir = std::env::var_os("TMPDIR").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let socket = socket_path_for_instance(
        tmpdir.as_deref(),
        &paths.state_dir(),
        home.as_deref(),
        paths.instance_suffix(),
    )?;
    let paths = paths.with_socket_name(socket);
    Ok(HeadlessPlatform::from_parts(capabilities(), paths)
        .with_secret_writer(Arc::new(write_private_file))
        .with_ipc_hooks(Arc::new(ensure_private_dir), Arc::new(harden_socket_file))
        .with_private_fs(Arc::new(fs::MacosPrivateFs))
        .with_received_files(Arc::new(fs::MacosReceivedFiles)))
}

/// # Errors
/// Fails when the home directory cannot be determined or no private socket path fits in `sun_path`.
pub fn daemon_platform(brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    let mut daemon = platform(brand)?.daemon();
    daemon.processes = Arc::new(inspector::MacosProcessInspector::new());
    #[cfg(unix)]
    {
        daemon.ipc = Arc::new(uds::MacosUdsIpc::new()?);
    }
    Ok(daemon)
}

/// # Errors
/// Fails when the home directory cannot be determined or no private socket path fits in `sun_path`.
pub fn shell_platform(brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    let mut shell = platform(brand)?.shell();
    // No native panel on macOS yet: holds use notifications and the web portal.
    shell.panel = Arc::new(agentchat_platform_portable::NoPanel);
    #[cfg(unix)]
    {
        shell.ipc = Arc::new(uds::MacosUdsIpc::new()?);
    }
    Ok(shell)
}

/// Fills `buf` from the OS CSPRNG.
///
/// # Errors
/// Returns `Unsupported` if the OS source is unavailable.
pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    agentchat_platform_portable::fill_random(buf)
}

/// Atomically writes a private runtime or secret file inside a `0700` parent directory with mode
/// `0600` on Unix.
///
/// # Errors
/// Propagates I/O and ownership check failures.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), PlatformError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_prefers_durable_state_dir_and_rejects_world_writable_tmp() {
        let darwin_tmp = Path::new("/var/folders/24/8k48jl6d249_n_qfxwsl6xvm0000gn/T/");
        let state = Path::new("/Users/alice/.local/state/agent-chat");
        let home = Path::new("/Users/alice");

        let preferred = socket_path(Some(darwin_tmp), state, Some(home)).unwrap();
        assert_eq!(preferred, "/Users/alice/.local/state/agent-chat/d.sock");
        assert!(preferred.len() <= SOCKET_PATH_BUDGET);
        assert!(preferred.len() < SUN_PATH_MAX);

        // When state_dir and home are both too long, falls back to private Darwin $TMPDIR.
        let huge_home = PathBuf::from(format!("/Users/{}", "a".repeat(90)));
        let huge_state = huge_home.join(".local/state/agent-chat");
        let from_tmp = socket_path(Some(darwin_tmp), &huge_state, Some(&huge_home)).unwrap();
        assert!(from_tmp.starts_with("/var/folders/"), "{from_tmp}");
        assert!(from_tmp.ends_with("/ac/d.sock"), "{from_tmp}");
        assert!(from_tmp.len() <= SOCKET_PATH_BUDGET);
        assert!(from_tmp.len() < SUN_PATH_MAX);

        // World-writable /tmp, /private/tmp, /var/tmp, /private/var/tmp must never be used.
        for bad_tmp in [
            "/tmp",
            "/tmp/",
            "/tmp/sub",
            "/private/tmp",
            "/var/tmp",
            "/private/var/tmp",
        ] {
            assert!(
                socket_path(Some(Path::new(bad_tmp)), &huge_state, Some(&huge_home)).is_err(),
                "must reject world-writable {bad_tmp}"
            );
            let p = socket_path(Some(Path::new(bad_tmp)), state, Some(home)).unwrap();
            assert!(!p.starts_with("/tmp"), "must not place socket in /tmp: {p}");
            assert!(
                !p.starts_with("/private/tmp"),
                "must not place socket in /private/tmp: {p}"
            );
            assert!(
                !p.starts_with("/var/tmp"),
                "must not place socket in /var/tmp: {p}"
            );
            assert!(p.len() <= SOCKET_PATH_BUDGET);
            assert!(p.len() < SUN_PATH_MAX);
        }
    }

    #[test]
    fn socket_path_falls_back_to_home_and_isolates_instance_suffixes() {
        let long_state = Path::new(
            "/Users/alice/.local/state/agent-chat/very/deeply/nested/workspace/profile/extra/directory/state",
        );
        assert!(long_state.join("d.sock").to_string_lossy().len() > SOCKET_PATH_BUDGET);
        let home = Path::new("/Users/alice");
        let p = socket_path(None, long_state, Some(home)).unwrap();
        assert_eq!(p, "/Users/alice/.ac/d.sock");
        assert!(p.len() <= SOCKET_PATH_BUDGET);
        assert!(p.len() < SUN_PATH_MAX);

        // Short instance suffix stays inline under <home>/.ac/.
        let profiled =
            socket_path_for_instance(None, long_state, Some(home), Some("-p-work")).unwrap();
        assert_eq!(profiled, "/Users/alice/.ac/d-p-work.sock");
        assert_ne!(profiled, p);

        // Long instance suffix that would overflow SOCKET_PATH_BUDGET hashes to d-h<8hex>.sock.
        let long_home = PathBuf::from(format!("/Users/{}", "b".repeat(65)));
        let long_suffix = "-p-very_long_profile_name_here.h-deadbeef";
        let hashed =
            socket_path_for_instance(None, long_state, Some(&long_home), Some(long_suffix))
                .unwrap();
        assert!(hashed.len() <= SOCKET_PATH_BUDGET, "{hashed}");
        assert!(hashed.contains("/.ac/d-h"), "{hashed}");
        assert!(hashed.ends_with(".sock"), "{hashed}");
        let other_hashed = socket_path_for_instance(
            None,
            long_state,
            Some(&long_home),
            Some("-p-different_profile_name.h-cafebabe"),
        )
        .unwrap();
        assert_ne!(hashed, other_hashed);

        // $TMPDIR fallback also isolates instance suffixes.
        let darwin_tmp = Path::new("/var/folders/24/8k48jl6d249_n_qfxwsl6xvm0000gn/T/");
        let huge_home = PathBuf::from(format!("/Users/{}", "a".repeat(100)));
        let huge_state = huge_home.join("state");
        let tmp_prof = socket_path_for_instance(
            Some(darwin_tmp),
            &huge_state,
            Some(&huge_home),
            Some("-p-a"),
        )
        .unwrap();
        assert!(tmp_prof.ends_with("/ac-p-a/d.sock"), "{tmp_prof}");
        assert!(tmp_prof.len() <= SOCKET_PATH_BUDGET);

        // If every private location exceeds Darwin's sun_path budget, fail rather than using /tmp.
        assert!(socket_path(Some(Path::new("/tmp")), &huge_state, Some(&huge_home)).is_err());
    }

    #[test]
    fn real_platform_uses_private_short_socket_and_mac_flags() {
        let p = platform(&Brand::CURRENT).unwrap();
        let socket = p.paths().daemon_socket_name();
        assert!(socket.len() <= SOCKET_PATH_BUDGET, "{socket}");
        assert!(socket.len() < SUN_PATH_MAX, "{socket}");
        assert!(
            !socket.starts_with("/tmp/"),
            "macOS socket must not live in world-writable /tmp: {socket}"
        );
        assert!(
            !socket.starts_with("/private/tmp/"),
            "macOS socket must not live in world-writable /private/tmp: {socket}"
        );
        let caps = p.caps();
        assert_eq!(caps.os, Os::Macos);
        assert_eq!(caps.max_local_socket_path_bytes, SUN_PATH_MAX);
        assert!(!caps.requires_daemon_claude_hold);
        assert!(caps.supports_codex_control_socket);
        assert!(daemon_platform(&Brand::CURRENT).is_ok());
        assert!(shell_platform(&Brand::CURRENT).is_ok());
    }

    #[test]
    fn distinct_users_get_distinct_sockets() {
        assert_ne!(user_tag(Some("alice"), "/a"), user_tag(Some("bob"), "/b"));
        assert_ne!(user_tag(None, "/Users/a"), user_tag(None, "/Users/b"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_store_and_ipc_enforce_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let paths = PortablePaths::rooted(root.path());
        let socket = socket_path(None, &paths.state_dir(), None).unwrap();
        let hp = HeadlessPlatform::from_parts(capabilities(), paths.with_socket_name(socket))
            .with_secret_writer(Arc::new(write_private_file))
            .with_ipc_hooks(Arc::new(ensure_private_dir), Arc::new(harden_socket_file));
        let daemon = hp.daemon();

        // SecretStore creates 0700 dir and 0600 secret files.
        daemon.secrets.put("k", b"v").await.unwrap();
        let secret_dir = root.path().join("state/secrets");
        assert_eq!(
            std::fs::metadata(&secret_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let entry = std::fs::read_dir(&secret_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            entry.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );

        // LocalIpc creates 0700 socket dir and 0600 socket file.
        let endpoint = root.path().join("sockdir/d.sock");
        let listener = daemon.ipc.bind(&endpoint.to_string_lossy()).await.unwrap();
        assert_eq!(
            std::fs::metadata(root.path().join("sockdir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&endpoint).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(listener);
    }
}
