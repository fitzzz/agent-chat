//! Small concrete adapters only the composition root needs: wall clock, OS entropy, the scrubbed
//! process spawner for connectors, and the "no side-helper model configured" worker runtime.

use std::sync::Arc;

use agentchat_connector_api::{ConnectorError, SpawnOutput, SpawnPort, SpawnRequest};
use agentchat_connector_host::spawn::ScrubbedSpawner as HostScrubbedSpawner;
use agentchat_ports::{
    AnswerError, Clock, Entropy, RepoReader, WorkerJob, WorkerOutput, WorkerRuntime,
};
use agentchat_protocol::Timestamp;
use async_trait::async_trait;

use crate::platform_select;

/// Wall-clock `ports::Clock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsClock;

impl Clock for OsClock {
    #[allow(
        clippy::disallowed_types,
        reason = "concrete ports::Clock adapter is the sanctioned SystemTime reader (boundaries.md)"
    )]
    fn now(&self) -> Timestamp {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Timestamp(ms)
    }
}

/// OS CSPRNG `ports::Entropy`. A failing kernel random source is unrecoverable for a process that
/// mints keys, so the daemon aborts instead of continuing with weak randomness.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, dst: &mut [u8]) {
        if let Err(e) = platform_select::fill_random(dst) {
            tracing::error!(error = %e, "OS random source failed; aborting");
            std::process::abort();
        }
    }
}

/// Environment variables every spawned helper gets, regardless of the request's allowlist.
pub const BASE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "USER",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "SystemRoot",
    "TEMP",
    "TMP",
];

/// Connector `SpawnPort`: delegates to `agentchat_connector_host::spawn::ScrubbedSpawner`
/// (enforcing `--force` argv refusal, secret-name scrubbing on both `env_allowlist` and `extra_env`,
/// bounded output, and hard timeouts) while extending the allowlist with non-secret `BASE_ENV`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScrubbedSpawner;

#[async_trait]
impl SpawnPort for ScrubbedSpawner {
    async fn run(&self, mut request: SpawnRequest) -> Result<SpawnOutput, ConnectorError> {
        for base in BASE_ENV {
            if !request.env_allowlist.iter().any(|n| n == base) {
                request.env_allowlist.push((*base).to_string());
            }
        }
        if !request.extra_env.iter().any(|(k, _)| k == "PATH") {
            let current_path = std::env::var_os("PATH");
            if let Some(augmented) = platform_select::augment_spawn_path(current_path.clone())
                && Some(&augmented) != current_path.as_ref()
                && let Some(path_str) = augmented.to_str()
            {
                request
                    .extra_env
                    .push(("PATH".to_string(), path_str.to_string()));
            }
        }
        HostScrubbedSpawner.run(request).await
    }
}

/// The side-helper runtime used until the user configures a model: always reports unavailable,
/// so Mode 2 honestly declines instead of guessing.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnconfiguredRuntime;

#[async_trait]
impl WorkerRuntime for UnconfiguredRuntime {
    fn id(&self) -> &str {
        "unconfigured"
    }

    fn is_configured(&self) -> bool {
        false
    }

    async fn run(
        &self,
        _job: WorkerJob,
        _repo: Option<Arc<dyn RepoReader>>,
    ) -> Result<WorkerOutput, AnswerError> {
        Err(AnswerError::Unavailable(
            "no side-helper model is configured on this device".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::time::Duration;

    use super::*;

    fn child_request(mode: &str) -> SpawnRequest {
        let exe = std::env::current_exe().expect("test binary path");
        SpawnRequest {
            program: exe,
            args: vec![
                "--exact".into(),
                "adapters::tests::spawner_child_helper".into(),
                "--nocapture".into(),
            ],
            cwd: None,
            env_allowlist: vec![],
            extra_env: vec![
                ("AGENTCHAT_TEST_EXTRA".into(), "1".into()),
                ("AGENTCHAT_SPAWNER_CHILD_MODE".into(), mode.into()),
            ],
            stdin: None,
            timeout_ms: 5_000,
            max_stdout_bytes: 1_024,
        }
    }

    /// Portable in-binary child helper invoked by `spawner_clears_env_bounds_output_and_times_out`
    /// so daemon tests run identically on Linux, macOS, and Windows with zero `sh`/`head`/`cat`.
    #[test]
    fn spawner_child_helper() {
        let Ok(mode) = std::env::var("AGENTCHAT_SPAWNER_CHILD_MODE") else {
            return;
        };
        let mut stdout = std::io::stdout().lock();
        match mode.as_str() {
            "env_and_flood" => {
                let extra = std::env::var("AGENTCHAT_TEST_EXTRA").unwrap_or_default();
                let leaked = std::env::var("CARGO_PKG_NAME").unwrap_or_default();
                let _ = writeln!(stdout, "AGENTCHAT_TEST_EXTRA={extra}");
                let _ = writeln!(stdout, "CARGO_PKG_NAME={leaked}");
                // 200 KB of output exceeds any pipe buffer: parent must keep draining past its cap.
                let chunk = [b'x'; 4_096];
                for _ in 0..50 {
                    let _ = stdout.write_all(&chunk);
                }
                let _ = stdout.flush();
            }
            "sleep" => {
                std::thread::sleep(Duration::from_secs(5));
            }
            "echo_stdin" => {
                let mut input = Vec::new();
                let _ = std::io::stdin().read_to_end(&mut input);
                let _ = stdout.write_all(b"STDIN:");
                let _ = stdout.write_all(&input);
                let _ = stdout.write_all(b":END\n");
                let _ = stdout.flush();
            }
            _ => {}
        }
    }

    #[test]
    fn clock_and_entropy() {
        assert!(OsClock.now().0 > 1_700_000_000_000);
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        OsEntropy.fill(&mut a);
        OsEntropy.fill(&mut b);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn spawner_clears_env_bounds_output_and_times_out() {
        let out = ScrubbedSpawner
            .run(child_request("env_and_flood"))
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.stdout.len(), 1_024);
        assert!(text.contains("AGENTCHAT_TEST_EXTRA=1"), "{text}");
        assert!(
            !text.contains("CARGO_PKG_NAME=agentchat-daemon"),
            "parent env leaked into child: {text}"
        );

        let mut slow = child_request("sleep");
        slow.timeout_ms = 80;
        slow.stdin = Some(vec![b'a'; 256 * 1024]);
        assert!(ScrubbedSpawner.run(slow).await.unwrap().timed_out);

        let mut input = child_request("echo_stdin");
        input.stdin = Some(b"hello".to_vec());
        let echoed = ScrubbedSpawner.run(input).await.unwrap();
        let echoed_text = String::from_utf8_lossy(&echoed.stdout);
        assert!(
            echoed_text.contains("STDIN:hello:END"),
            "stdin was not delivered: {echoed_text}"
        );

        // CM-54: daemon ScrubbedSpawner must refuse `--force` and scrub secret-named env vars.
        let mut forced = child_request("env_and_flood");
        forced.args.push("--force".into());
        assert!(ScrubbedSpawner.run(forced).await.is_err());
    }

    #[tokio::test]
    async fn unconfigured_runtime_declines() {
        let job = WorkerJob {
            system_prompt: String::new(),
            user_prompt: String::new(),
            allow_read_tools: false,
            max_tool_calls: 0,
        };
        assert!(matches!(
            UnconfiguredRuntime.run(job, None).await,
            Err(AnswerError::Unavailable(_))
        ));
    }

    #[test]
    fn base_env_includes_tmpdir_and_xdg_dirs() {
        for required in [
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_DATA_HOME",
        ] {
            assert!(
                BASE_ENV.contains(&required),
                "BASE_ENV must include {required}"
            );
        }
    }
}
