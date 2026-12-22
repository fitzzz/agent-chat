//! Starting `agentchatd` without handing it the caller's keys and tokens.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

use agentchat_platform_api::daemon_env::{CLEAN_ENV_REQUEST, RUNTIME_DIR_HANDOFF, daemon_env};
use etcetera::base_strategy::{BaseStrategy as _, choose_base_strategy};

/// Replaces `cmd`'s environment with the part of ours a daemon needs, and asks
/// `agentchatd --daemonize` to do the same for the detached process.
pub fn clean_daemon_env(cmd: &mut Command) {
    let runtime = choose_base_strategy().ok().and_then(|s| s.runtime_dir());
    clean_env_from(cmd, |name| std::env::var_os(name), runtime);
}

fn clean_env_from(
    cmd: &mut Command,
    lookup: impl Fn(&str) -> Option<OsString>,
    runtime: Option<PathBuf>,
) {
    cmd.env_clear()
        .envs(daemon_env(lookup))
        .env(CLEAN_ENV_REQUEST, "1");
    if let Some(dir) = runtime {
        cmd.env(RUNTIME_DIR_HANDOFF, dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allowed_settings_reach_the_daemon() {
        let mut cmd = Command::new("unused");
        cmd.env("OPENAI_API_KEY", "leftover");
        clean_env_from(
            &mut cmd,
            |name| match name {
                "HOME" => Some("/home/box".into()),
                "OPENAI_API_KEY" => Some("secret".into()),
                _ => None,
            },
            Some("/run/user/7".into()),
        );
        let env: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_str().unwrap(), v.and_then(|v| v.to_str()).unwrap()))
            .collect();
        assert_eq!(
            env,
            [
                (CLEAN_ENV_REQUEST, "1"),
                (RUNTIME_DIR_HANDOFF, "/run/user/7"),
                ("HOME", "/home/box"),
            ]
        );
    }
}
