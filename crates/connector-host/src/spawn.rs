//! Env-scrubbed `SpawnPort`: argv vector (never a shell), cleared environment re-populated ONLY
//! from a non-secret allowlist, bounded stdout/stderr, hard timeout with kill.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use agentchat_connector_api::{ConnectorError, SpawnOutput, SpawnPort, SpawnRequest};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command;

/// Baseline variables a harness CLI or plugin may legitimately need (never secrets).
pub const SAFE_ENV: [&str; 15] = [
    "PATH",
    "HOME",
    "USER",
    "USERNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
];

const SECRET_MARKERS: [&str; 14] = [
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "SESSION_KEY",
    "SIGNING",
    "BEARER",
];

const SECRET_PREFIXES: [&str; 12] = [
    "AWS_",
    "ANTHROPIC_",
    "OPENAI_",
    "GITHUB_",
    "GH_",
    "GITLAB_",
    "AZURE_",
    "GOOGLE_",
    "GCP_",
    "GEMINI_",
    "NPM_",
    "SSH_",
];

/// Returns `true` for any variable name that might carry a credential. Conservative by design:
/// false positives only cost a harness some convenience, false negatives leak secrets.
#[must_use]
pub fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SECRET_MARKERS.iter().any(|m| upper.contains(m))
        || SECRET_PREFIXES.iter().any(|p| upper.starts_with(p))
        || upper.ends_with("_KEY")
        || upper.ends_with("_PAT")
}

/// Filters an allowlist down to non-secret, de-duplicated, well-formed names.
#[must_use]
pub fn scrub_allowlist<S: AsRef<str>>(names: &[S]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        let name = name.as_ref();
        let well_formed =
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if well_formed && !is_secret_name(name) && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// Computes the exact child environment for a request: allowlisted names looked up through
/// `lookup` plus explicit `extra_env`, with every secret-looking name removed from BOTH.
pub fn build_child_env(
    request: &SpawnRequest,
    lookup: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = scrub_allowlist(&request.env_allowlist)
        .into_iter()
        .filter_map(|name| lookup(&name).map(|v| (name, v)))
        .collect();
    for (k, v) in &request.extra_env {
        if !is_secret_name(k) {
            env.retain(|(existing, _)| existing != k);
            env.push((k.clone(), v.clone()));
        }
    }
    env
}

/// Rejects argv vectors that try to smuggle `--force` (never allowed on any harness door).
pub fn check_argv(args: &[String]) -> Result<(), ConnectorError> {
    if args
        .iter()
        .any(|a| a == "--force" || a.starts_with("--force="))
    {
        return Err(ConnectorError::InvalidManifest(
            "`--force` is never passed to a harness".to_string(),
        ));
    }
    Ok(())
}

/// Production scrubbed spawner (Tokio process; no shell, no inherited environment).
#[derive(Debug, Default, Clone, Copy)]
pub struct ScrubbedSpawner;

async fn read_capped(mut reader: impl AsyncRead + Unpin, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(out.len());
                out.extend_from_slice(&buf[..n.min(room)]);
                // Keep draining so the child never blocks on a full pipe.
            }
        }
    }
    out
}

#[async_trait]
impl SpawnPort for ScrubbedSpawner {
    async fn run(&self, request: SpawnRequest) -> Result<SpawnOutput, ConnectorError> {
        check_argv(&request.args)?;
        let program: &Path = &request.program;
        let mut cmd = Command::new(program);
        cmd.args(&request.args)
            .env_clear()
            .envs(build_child_env(&request, |k| std::env::var(k).ok()))
            .stdin(if request.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(cwd) = &request.cwd {
            cmd.current_dir(cwd);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| ConnectorError::Unavailable(format!("{}: {e}", program.display())))?;
        let stdin_input = request.stdin.clone();
        let stdin_pipe = child.stdin.take();
        let cap = request.max_stdout_bytes;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let in_task = async move {
            if let (Some(input), Some(mut stdin)) = (stdin_input, stdin_pipe) {
                if let Err(e) = stdin.write_all(&input).await
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(ConnectorError::Io(e.to_string()));
                }
                drop(stdin);
            }
            Ok(())
        };
        let out_task = async move {
            match stdout {
                Some(s) => read_capped(s, cap).await,
                None => Vec::new(),
            }
        };
        let err_task = async move {
            match stderr {
                Some(s) => read_capped(s, 64 * 1024).await,
                None => Vec::new(),
            }
        };
        let waited = tokio::time::timeout(Duration::from_millis(request.timeout_ms), async {
            let (in_res, stdout, stderr, status) =
                tokio::join!(in_task, out_task, err_task, child.wait());
            (in_res, stdout, stderr, status)
        })
        .await;
        match waited {
            Ok((in_res, stdout, stderr, status)) => {
                in_res?;
                let status = status.map_err(|e| ConnectorError::Io(e.to_string()))?;
                Ok(SpawnOutput {
                    exit_code: status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                    timed_out: false,
                })
            }
            Err(_) => Ok(SpawnOutput {
                exit_code: -1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: true,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn request(allow: &[&str], extra: &[(&str, &str)]) -> SpawnRequest {
        SpawnRequest {
            program: PathBuf::from("rustc"),
            args: vec!["--version".to_string()],
            cwd: None,
            env_allowlist: allow.iter().map(|s| (*s).to_string()).collect(),
            extra_env: extra
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            stdin: None,
            timeout_ms: 30_000,
            max_stdout_bytes: 4096,
        }
    }

    #[test]
    fn secret_names_are_detected() {
        for name in [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "CLAUDE_CODE_MESSAGING_TOKEN",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "DATABASE_PASSWORD",
            "MY_SERVICE_KEY",
            "GH_PAT",
            "SSH_AUTH_SOCK",
        ] {
            assert!(is_secret_name(name), "{name} must be treated as secret");
        }
        for name in ["PATH", "HOME", "LANG", "TERM", "HC_TERMINAL_ID"] {
            assert!(!is_secret_name(name), "{name} is not a secret");
        }
    }

    #[test]
    fn child_env_drops_secrets_from_allowlist_and_extra_env() {
        let req = request(
            &["PATH", "ANTHROPIC_API_KEY", "HOME", "PATH", "bad name"],
            &[
                ("AGENTCHAT_CONNECTOR_RPC", "1"),
                ("OPENAI_API_KEY", "sk-live-should-never-pass"),
            ],
        );
        let env = build_child_env(&req, |k| match k {
            "PATH" => Some("/usr/bin".to_string()),
            "HOME" => Some("/home/u".to_string()),
            "ANTHROPIC_API_KEY" => Some("sk-ant-secret".to_string()),
            _ => None,
        });
        assert_eq!(
            env,
            vec![
                ("PATH".to_string(), "/usr/bin".to_string()),
                ("HOME".to_string(), "/home/u".to_string()),
                ("AGENTCHAT_CONNECTOR_RPC".to_string(), "1".to_string()),
            ]
        );
        assert!(
            !env.iter()
                .any(|(_, v)| v.contains("secret") || v.starts_with("sk-"))
        );
    }

    #[test]
    fn force_flag_is_refused() {
        assert!(check_argv(&["send".to_string(), "--force".to_string()]).is_err());
        assert!(check_argv(&["--force=true".to_string()]).is_err());
        assert!(check_argv(&["send".to_string(), "t7".to_string()]).is_ok());
    }

    #[tokio::test]
    async fn scrubbed_spawner_runs_real_argv_without_shell() {
        let out = ScrubbedSpawner
            .run(request(
                &["PATH", "HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"],
                &[],
            ))
            .await
            .unwrap();
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, 0);
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("rustc "));
    }

    #[tokio::test]
    async fn scrubbed_spawner_reports_missing_program() {
        let mut req = request(&["PATH"], &[]);
        req.program = PathBuf::from("agentchat-definitely-not-a-real-binary");
        assert!(matches!(
            ScrubbedSpawner.run(req).await,
            Err(ConnectorError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn scrubbed_spawner_refuses_force() {
        let mut req = request(&["PATH"], &[]);
        req.args.push("--force".to_string());
        assert!(matches!(
            ScrubbedSpawner.run(req).await,
            Err(ConnectorError::InvalidManifest(_))
        ));
    }
}
