//! `bwrap` (bubblewrap) sandbox for optional CLI/ACP side-helper workers: read-only system and
//! workspace binds, tmpfs home, unshared PID/IPC/UTS (and network unless allowed), cleared
//! environment, dies with its parent.

use std::path::{Path, PathBuf};

use agentchat_platform_api::{
    PlatformError, Sandbox, SandboxPolicy, SandboxStrength, SandboxedCommand,
};
use agentchat_platform_portable::NoSandbox;

/// System directories bound read-only when present.
pub const SYSTEM_RO_BINDS: &[&str] = &["/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/opt"];
/// Default `PATH` inside the sandbox.
pub const SANDBOX_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

#[derive(Clone, Debug)]
pub struct BwrapSandbox {
    bwrap: Option<PathBuf>,
    home: PathBuf,
}

impl BwrapSandbox {
    #[must_use]
    pub fn new(bwrap: Option<PathBuf>, home: PathBuf) -> Self {
        Self { bwrap, home }
    }

    fn args(&self, command: &SandboxedCommand, policy: &SandboxPolicy) -> Vec<String> {
        let mut a: Vec<String> = [
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        if !policy.allow_network {
            a.push("--unshare-net".into());
        }
        for dir in SYSTEM_RO_BINDS {
            a.extend(["--ro-bind-try".into(), (*dir).into(), (*dir).into()]);
        }
        a.extend([
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
        ]);
        a.extend(["--tmpfs".into(), "/tmp".into()]);
        if policy.tmpfs_home {
            a.extend(["--tmpfs".into(), path_arg(&self.home)]);
        }
        for p in &policy.ro_binds {
            a.extend(["--ro-bind".into(), path_arg(p), path_arg(p)]);
        }
        for p in &policy.rw_binds {
            a.extend(["--bind".into(), path_arg(p), path_arg(p)]);
        }
        a.push("--clearenv".into());
        a.extend(["--setenv".into(), "PATH".into(), SANDBOX_PATH.into()]);
        a.extend(["--setenv".into(), "HOME".into(), path_arg(&self.home)]);
        for (k, v) in &command.env {
            a.extend(["--setenv".into(), k.clone(), v.clone()]);
        }
        if let Some(cwd) = &command.cwd {
            a.extend(["--chdir".into(), path_arg(cwd)]);
        }
        a.push("--".into());
        a.push(path_arg(&command.program));
        a.extend(command.args.iter().cloned());
        a
    }
}

fn path_arg(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

impl Sandbox for BwrapSandbox {
    fn strength(&self) -> SandboxStrength {
        if self.bwrap.is_some() {
            SandboxStrength::Full
        } else {
            SandboxStrength::None
        }
    }

    fn wrap(
        &self,
        command: SandboxedCommand,
        policy: &SandboxPolicy,
    ) -> Result<SandboxedCommand, PlatformError> {
        let Some(bwrap) = &self.bwrap else {
            return NoSandbox.wrap(command, policy);
        };
        if command
            .env
            .iter()
            .any(|(k, _)| k.is_empty() || k.contains('='))
        {
            return Err(PlatformError::PermissionDenied(
                "invalid environment variable name".to_string(),
            ));
        }
        Ok(SandboxedCommand {
            program: bwrap.clone(),
            args: self.args(&command, policy),
            cwd: None,
            env: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd() -> SandboxedCommand {
        SandboxedCommand {
            program: "/usr/bin/claude".into(),
            args: vec!["-p".into(), "hi".into()],
            cwd: Some("/work/repo".into()),
            env: vec![("ANTHROPIC_BASE_URL".into(), "http://127.0.0.1:9".into())],
        }
    }

    #[test]
    fn builds_locked_down_bwrap_invocation() {
        let sb = BwrapSandbox::new(Some("/usr/bin/bwrap".into()), "/home/a".into());
        assert_eq!(sb.strength(), SandboxStrength::Full);
        let policy = SandboxPolicy {
            ro_binds: vec!["/work/repo".into()],
            rw_binds: vec![],
            allow_network: false,
            tmpfs_home: true,
        };
        let wrapped = sb.wrap(cmd(), &policy).unwrap();
        assert_eq!(wrapped.program, PathBuf::from("/usr/bin/bwrap"));
        let a = wrapped.args.join(" ");
        assert!(a.contains("--unshare-net"));
        assert!(a.contains("--ro-bind /work/repo /work/repo"));
        assert!(a.contains("--tmpfs /home/a"));
        assert!(a.contains("--clearenv"));
        assert!(a.contains("--setenv ANTHROPIC_BASE_URL http://127.0.0.1:9"));
        assert!(a.contains("--chdir /work/repo"));
        assert!(a.ends_with("-- /usr/bin/claude -p hi"));
        assert!(wrapped.env.is_empty());
    }

    #[test]
    fn network_allowed_skips_unshare_net_and_missing_bwrap_refuses() {
        let sb = BwrapSandbox::new(Some("/usr/bin/bwrap".into()), "/home/a".into());
        let open = SandboxPolicy {
            allow_network: true,
            ..SandboxPolicy::default()
        };
        assert!(
            !sb.wrap(cmd(), &open)
                .unwrap()
                .args
                .contains(&"--unshare-net".to_string())
        );
        let none = BwrapSandbox::new(None, "/home/a".into());
        assert_eq!(none.strength(), SandboxStrength::None);
        assert!(none.wrap(cmd(), &SandboxPolicy::default()).is_err());
        let mut bad = cmd();
        bad.env.push(("A=B".into(), "x".into()));
        assert!(sb.wrap(bad, &open).is_err());
    }
}
