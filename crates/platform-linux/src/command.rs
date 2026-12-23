//! A narrow, injectable command runner (no shell interpolation, bounded wait) so lifecycle,
//! presence, and launcher logic are unit-testable without touching the host.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use agentchat_platform_api::PlatformError;
use async_trait::async_trait;

/// Longest a short-lived helper (`systemctl`, `loginctl`, `pkcheck`, ...) may run.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    #[must_use]
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Absolute path of `program` on `PATH`, if installed.
    fn find(&self, program: &str) -> Option<PathBuf>;
    /// Runs `program args...` to completion (bounded by [`COMMAND_TIMEOUT`]).
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, PlatformError>;
    /// Starts `program args...` detached (GUI launchers).
    async fn spawn(&self, program: &str, args: &[String]) -> Result<(), PlatformError>;
}

/// Searches `path_var` (a `PATH`-style list) for an executable file named `program`.
#[must_use]
pub fn find_in_path(program: &str, path_var: Option<OsString>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    std::env::split_paths(&path_var?)
        .map(|dir| dir.join(program))
        .find(|candidate| {
            std::fs::metadata(candidate)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// Runs real host commands through `tokio::process`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRunner;

#[async_trait]
impl CommandRunner for SystemRunner {
    fn find(&self, program: &str) -> Option<PathBuf> {
        find_in_path(program, std::env::var_os("PATH"))
    }

    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, PlatformError> {
        let child = tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| PlatformError::Io(format!("spawn {program}: {e}")))?;
        let out = tokio::time::timeout(COMMAND_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| PlatformError::Io(format!("{program} timed out")))?
            .map_err(|e| PlatformError::Io(format!("{program}: {e}")))?;
        Ok(CommandOutput {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    async fn spawn(&self, program: &str, args: &[String]) -> Result<(), PlatformError> {
        let mut child = tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| PlatformError::Io(format!("spawn {program}: {e}")))?;
        // Reap in the background so detached launchers never become zombies.
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    /// Scripted runner recording every invocation.
    #[derive(Debug, Default)]
    pub(crate) struct FakeRunner {
        pub installed: Vec<String>,
        pub outputs: Mutex<BTreeMap<String, CommandOutput>>,
        pub calls: Mutex<Vec<(String, Vec<String>, bool)>>,
    }

    impl FakeRunner {
        pub(crate) fn with(installed: &[&str]) -> Self {
            Self {
                installed: installed.iter().map(ToString::to_string).collect(),
                ..Self::default()
            }
        }

        pub(crate) fn script(&self, program: &str, status: i32, stdout: &str) {
            self.script_with_stderr(program, status, stdout, "");
        }

        pub(crate) fn script_with_stderr(
            &self,
            program: &str,
            status: i32,
            stdout: &str,
            stderr: &str,
        ) {
            self.outputs.lock().unwrap().insert(
                program.to_string(),
                CommandOutput {
                    status: Some(status),
                    stdout: stdout.to_string(),
                    stderr: stderr.to_string(),
                },
            );
        }

        pub(crate) fn calls(&self) -> Vec<(String, Vec<String>, bool)> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CommandRunner for FakeRunner {
        fn find(&self, program: &str) -> Option<PathBuf> {
            self.installed
                .iter()
                .any(|p| p == program)
                .then(|| PathBuf::from(format!("/usr/bin/{program}")))
        }

        async fn run(
            &self,
            program: &str,
            args: &[String],
        ) -> Result<CommandOutput, PlatformError> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), args.to_vec(), false));
            Ok(self
                .outputs
                .lock()
                .unwrap()
                .get(program)
                .cloned()
                .unwrap_or(CommandOutput {
                    status: Some(0),
                    ..CommandOutput::default()
                }))
        }

        async fn spawn(&self, program: &str, args: &[String]) -> Result<(), PlatformError> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), args.to_vec(), true));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_executables_on_path() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("tool");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("data"), "x").unwrap();
        let path = Some(dir.path().as_os_str().to_owned());
        assert_eq!(find_in_path("tool", path.clone()), Some(exe));
        assert_eq!(find_in_path("data", path.clone()), None);
        assert_eq!(find_in_path("missing", path), None);
    }

    #[tokio::test]
    async fn system_runner_captures_output() {
        let out = SystemRunner
            .run("sh", &["-c".into(), "echo hi; exit 3".into()])
            .await
            .unwrap();
        assert_eq!(out.status, Some(3));
        assert_eq!(out.stdout.trim(), "hi");
        assert!(!out.success());
    }
}
