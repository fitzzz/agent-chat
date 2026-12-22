//! Runtime-profile detection: tells a managed Grokbot container apart from every ordinary Linux
//! desktop, server, and developer container.
//!
//! The decision is a pure function over [`EnvironmentFacts`]. Any sign of a systemd-managed
//! machine forces [`RuntimeProfile::Standard`], even over an explicit pin or environment override,
//! because the managed profile delegates tool confinement to a host that only exists there.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, RuntimeProfile};
use agentchat_platform_portable::PortablePaths;

use crate::files::current_euid;

const CONTAINER_INITS: &[&str] = &["tini", "docker-init", "dumb-init"];
const VENDOR_ENV: &[&str] = &["GROKBOT_SANDBOX", "GROKBOT_BOX_ID", "XAI_BOT_ID"];

/// Everything the detector looks at (tests build these by hand).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvironmentFacts {
    /// `<PREFIX>RUNTIME_PROFILE`, lowercased.
    pub override_profile: Option<String>,
    /// `/run/systemd/system` exists.
    pub systemd_booted: bool,
    /// Command name of PID 1 (`None` when `/proc` cannot answer).
    pub pid1_comm: Option<String>,
    /// `$XDG_RUNTIME_DIR/systemd/private` exists.
    pub systemd_user_active: bool,
    /// Profile pinned in `host-profile.json`.
    pub pinned_profile: Option<RuntimeProfile>,
    pub home_dir: Option<PathBuf>,
    pub user: Option<String>,
    pub home_box_exists: bool,
    pub workspace_exists: bool,
    /// `/home/box` and `/workspace` share one volume that is not the root filesystem.
    pub shared_persistent_volume: bool,
    pub browser_cdp_exists: bool,
    pub screenshots_exists: bool,
    /// A non-empty vendor marker variable is set.
    pub vendor_env_present: bool,
}

/// Decides the runtime profile. A session D-Bus is deliberately not a veto: the container's
/// virtual desktop can run its own session bus.
#[must_use]
pub fn detect_runtime_profile(facts: &EnvironmentFacts) -> RuntimeProfile {
    let forced_standard = facts.override_profile.as_deref() == Some("standard")
        || facts.systemd_booted
        || facts.systemd_user_active;
    // An unreadable PID 1 proves nothing about the machine, so it never activates.
    let Some(init) = facts.pid1_comm.as_deref() else {
        return RuntimeProfile::Standard;
    };
    if forced_standard || init == "systemd" {
        return RuntimeProfile::Standard;
    }
    let pinned = facts.pinned_profile == Some(RuntimeProfile::Grokbot)
        || facts.override_profile.as_deref() == Some("grokbot");
    if pinned || (CONTAINER_INITS.contains(&init) && structural_signals(facts) >= 2) {
        RuntimeProfile::Grokbot
    } else {
        RuntimeProfile::Standard
    }
}

fn structural_signals(facts: &EnvironmentFacts) -> usize {
    let desktop_artifacts = facts.browser_cdp_exists || facts.screenshots_exists;
    let box_user = facts.home_dir.as_deref() == Some(Path::new("/home/box"))
        || (facts.user.as_deref() == Some("box") && facts.home_box_exists);
    // Desktop artifacts live inside `/workspace`; they count once, below.
    let box_workspace = facts.workspace_exists && facts.shared_persistent_volume;
    [
        box_user,
        box_workspace,
        desktop_artifacts || facts.vendor_env_present,
    ]
    .into_iter()
    .filter(|signal| *signal)
    .count()
}

/// Gathers [`EnvironmentFacts`] from the running system (read-only, no subprocesses).
#[must_use]
pub fn probe_environment_facts(brand: &Brand, paths: &PortablePaths) -> EnvironmentFacts {
    let var = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let dev = |p: &str| std::fs::metadata(p).ok().map(|m| m.dev());
    let home_box = Path::new("/home/box");
    let workspace = Path::new("/workspace");
    let volume = dev("/workspace");
    EnvironmentFacts {
        override_profile: var(&brand.env_var("RUNTIME_PROFILE")).map(|v| v.to_ascii_lowercase()),
        systemd_booted: Path::new("/run/systemd/system").exists(),
        pid1_comm: std::fs::read_to_string("/proc/1/comm")
            .ok()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty()),
        systemd_user_active: var("XDG_RUNTIME_DIR")
            .is_some_and(|d| Path::new(&d).join("systemd/private").exists()),
        pinned_profile: paths.read_host_profile_pin(),
        home_dir: var("HOME").map(PathBuf::from),
        user: var("USER").or_else(|| var("LOGNAME")),
        home_box_exists: home_box.is_dir(),
        workspace_exists: workspace.is_dir(),
        shared_persistent_volume: volume.is_some()
            && dev("/home/box") == volume
            && dev("/") != volume,
        browser_cdp_exists: workspace.join("browser-cdp").exists(),
        screenshots_exists: workspace.join("screenshots").exists(),
        vendor_env_present: VENDOR_ENV.iter().any(|k| var(k).is_some()),
    }
}

/// Verifies that `dir` is a real `0700` directory owned by the current user and that every entry
/// is a regular `0600` file owned by the same user. Never repairs anything: a mismatch means
/// something else touched the vault.
///
/// # Errors
/// `PermissionDenied` describing the first violation, or I/O failures.
pub fn audit_private_secret_dir(dir: &Path) -> Result<(), PlatformError> {
    let refuse = |path: &Path, why: &str| {
        Err(PlatformError::PermissionDenied(format!(
            "{} {why}",
            path.display()
        )))
    };
    let io = |path: &Path, e: &std::io::Error| {
        PlatformError::Io(format!("inspect {}: {e}", path.display()))
    };
    let Some(uid) = current_euid() else {
        return Err(PlatformError::Io(
            "cannot determine current uid".to_string(),
        ));
    };
    let meta = std::fs::symlink_metadata(dir).map_err(|e| io(dir, &e))?;
    if !meta.file_type().is_dir() {
        return refuse(dir, "must be a real directory, not a symlink");
    }
    if meta.uid() != uid {
        return refuse(dir, "is owned by another user");
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        return refuse(dir, "must have mode 0700");
    }
    for entry in std::fs::read_dir(dir).map_err(|e| io(dir, &e))? {
        let path = entry.map_err(|e| io(dir, &e))?.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            // A concurrent atomic write renamed its temporary file away.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io(&path, &e)),
        };
        if !meta.file_type().is_file() {
            return refuse(&path, "must be a regular file, not a symlink");
        }
        if meta.uid() != uid {
            return refuse(&path, "is owned by another user");
        }
        if meta.permissions().mode() & 0o777 != 0o600 {
            return refuse(&path, "must have mode 0600");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;

    use super::*;

    /// The managed container as observed: `tini`, user `box`, one shared persistent volume.
    fn container() -> EnvironmentFacts {
        EnvironmentFacts {
            pid1_comm: Some("tini".into()),
            home_dir: Some("/home/box".into()),
            user: Some("box".into()),
            home_box_exists: true,
            workspace_exists: true,
            shared_persistent_volume: true,
            ..EnvironmentFacts::default()
        }
    }

    fn is_grokbot(facts: &EnvironmentFacts) -> bool {
        detect_runtime_profile(facts) == RuntimeProfile::Grokbot
    }

    #[test]
    fn container_is_detected_without_configuration() {
        assert!(is_grokbot(&container()));
        for init in ["docker-init", "dumb-init"] {
            assert!(is_grokbot(&EnvironmentFacts {
                pid1_comm: Some(init.into()),
                ..container()
            }));
        }
    }

    #[test]
    fn every_hard_negative_beats_structure_pin_and_override() {
        let pinned = EnvironmentFacts {
            pinned_profile: Some(RuntimeProfile::Grokbot),
            override_profile: Some("grokbot".into()),
            browser_cdp_exists: true,
            screenshots_exists: true,
            vendor_env_present: true,
            ..container()
        };
        assert!(is_grokbot(&pinned));
        for vetoed in [
            EnvironmentFacts {
                systemd_booted: true,
                ..pinned.clone()
            },
            EnvironmentFacts {
                pid1_comm: Some("systemd".into()),
                ..pinned.clone()
            },
            EnvironmentFacts {
                systemd_user_active: true,
                ..pinned.clone()
            },
            EnvironmentFacts {
                override_profile: Some("standard".into()),
                ..pinned.clone()
            },
            EnvironmentFacts {
                pid1_comm: None,
                ..pinned.clone()
            },
        ] {
            assert!(!is_grokbot(&vetoed), "{vetoed:?}");
        }
    }

    #[test]
    fn a_pin_or_override_activates_any_non_systemd_container() {
        let plain = EnvironmentFacts {
            pid1_comm: Some("sh".into()),
            ..EnvironmentFacts::default()
        };
        assert!(!is_grokbot(&plain));
        assert!(is_grokbot(&EnvironmentFacts {
            pinned_profile: Some(RuntimeProfile::Grokbot),
            ..plain.clone()
        }));
        assert!(is_grokbot(&EnvironmentFacts {
            override_profile: Some("grokbot".into()),
            ..plain.clone()
        }));
        assert!(!is_grokbot(&EnvironmentFacts {
            override_profile: Some("something".into()),
            pinned_profile: Some(RuntimeProfile::Standard),
            ..plain
        }));
    }

    #[test]
    fn generic_containers_stay_standard() {
        // VS Code dev container and plain Docker with an init.
        for (home, user) in [("/home/vscode", "vscode"), ("/root", "root")] {
            assert!(!is_grokbot(&EnvironmentFacts {
                pid1_comm: Some("docker-init".into()),
                home_dir: Some(home.into()),
                user: Some(user.into()),
                ..EnvironmentFacts::default()
            }));
        }
        // A `/workspace` bind mount alone is only one signal at most.
        assert!(!is_grokbot(&EnvironmentFacts {
            pid1_comm: Some("tini".into()),
            home_dir: Some("/root".into()),
            workspace_exists: true,
            shared_persistent_volume: true,
            ..EnvironmentFacts::default()
        }));
        // Screenshots or a browser folder in a mounted repository are one signal, not two.
        let dev_container = EnvironmentFacts {
            pid1_comm: Some("docker-init".into()),
            home_dir: Some("/home/vscode".into()),
            user: Some("vscode".into()),
            workspace_exists: true,
            screenshots_exists: true,
            browser_cdp_exists: true,
            ..EnvironmentFacts::default()
        };
        assert!(!is_grokbot(&dev_container));
        assert!(is_grokbot(&EnvironmentFacts {
            home_dir: Some("/home/box".into()),
            ..dev_container.clone()
        }));
        assert!(is_grokbot(&EnvironmentFacts {
            shared_persistent_volume: true,
            ..dev_container
        }));
        // The full structure without a container init is not enough either.
        assert!(!is_grokbot(&EnvironmentFacts {
            pid1_comm: Some("bash".into()),
            ..container()
        }));
    }

    #[test]
    fn two_of_three_structural_signals_are_required() {
        // (box user, workspace volume, vendor marker) -> detected
        for (s1, s2, s3) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let facts = EnvironmentFacts {
                pid1_comm: Some("tini".into()),
                home_dir: s1.then(|| PathBuf::from("/home/box")),
                workspace_exists: s2,
                shared_persistent_volume: s2,
                vendor_env_present: s3,
                ..EnvironmentFacts::default()
            };
            let signals = usize::from(s1) + usize::from(s2) + usize::from(s3);
            assert_eq!(is_grokbot(&facts), signals >= 2, "{facts:?}");
        }
    }

    #[test]
    fn a_systemd_host_probes_as_standard() {
        let root = tempfile::tempdir().unwrap();
        let facts = probe_environment_facts(&Brand::CURRENT, &PortablePaths::rooted(root.path()));
        assert_eq!(facts.pinned_profile, None);
        if facts.systemd_booted {
            assert_eq!(detect_runtime_profile(&facts), RuntimeProfile::Standard);
        }
    }

    #[test]
    fn secret_dir_audit_reports_every_violation_and_repairs_nothing() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("secrets");
        assert!(audit_private_secret_dir(&dir).is_err(), "missing directory");
        crate::files::write_private_file(&dir.join("a.secret"), b"x").unwrap();
        audit_private_secret_dir(&dir).unwrap();

        std::fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
        assert!(audit_private_secret_dir(&dir).is_err(), "group-readable");
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o750,
            "the audit must not repair permissions"
        );
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

        let file = dir.join("a.secret");
        std::fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
        assert!(audit_private_secret_dir(&dir).is_err(), "readable secret");
        std::fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();

        std::os::unix::fs::symlink("/etc/hostname", dir.join("b.secret")).unwrap();
        assert!(audit_private_secret_dir(&dir).is_err(), "symlinked secret");

        let link = root.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(audit_private_secret_dir(&link).is_err(), "symlinked dir");
    }
}
