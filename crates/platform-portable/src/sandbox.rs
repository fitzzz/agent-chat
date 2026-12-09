//! The honest "no sandbox" fallback: it never pretends to isolate anything.

use agentchat_platform_api::{
    PlatformError, Sandbox, SandboxPolicy, SandboxStrength, SandboxedCommand,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct NoSandbox;

impl Sandbox for NoSandbox {
    fn strength(&self) -> SandboxStrength {
        SandboxStrength::None
    }

    /// Passes a command through only when the policy asks for no isolation at all; any
    /// restriction is refused rather than silently ignored.
    fn wrap(
        &self,
        command: SandboxedCommand,
        policy: &SandboxPolicy,
    ) -> Result<SandboxedCommand, PlatformError> {
        let unrestricted = policy.allow_network
            && policy.ro_binds.is_empty()
            && policy.rw_binds.is_empty()
            && !policy.tmpfs_home;
        if unrestricted {
            Ok(command)
        } else {
            Err(PlatformError::Unsupported(
                "no sandbox is available on this platform".to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_restricted_policies() {
        let cmd = SandboxedCommand {
            program: "tool".into(),
            args: vec![],
            cwd: None,
            env: vec![],
        };
        assert_eq!(NoSandbox.strength(), SandboxStrength::None);
        assert!(
            NoSandbox
                .wrap(cmd.clone(), &SandboxPolicy::default())
                .is_err()
        );
        let open = SandboxPolicy {
            allow_network: true,
            ..SandboxPolicy::default()
        };
        assert_eq!(NoSandbox.wrap(cmd.clone(), &open).unwrap(), cmd);
    }
}
