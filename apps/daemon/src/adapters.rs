//! Small concrete adapters only the composition root needs: wall clock, OS entropy, the scrubbed
//! process spawner for connectors, and the "no side-helper model configured" worker runtime.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use agentchat_connector_api::{ConnectorError, SpawnOutput, SpawnPort, SpawnRequest};
use agentchat_ports::{
    AnswerError, Clock, Entropy, RepoReader, WorkerJob, WorkerOutput, WorkerRuntime,
};
use agentchat_protocol::Timestamp;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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
    "SystemRoot",
    "TEMP",
    "TMP",
];

/// Connector `SpawnPort`: no shell, cleared environment (allowlist only), optional stdin,
/// bounded output, hard timeout, killed on drop.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScrubbedSpawner;

/// Largest stderr excerpt kept from a spawned helper.
pub const STDERR_CAP: usize = 64 * 1024;

/// Reads `reader` to EOF, keeping at most `cap` bytes.
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(reader: Option<R>, cap: usize) -> Vec<u8> {
    let Some(mut reader) = reader else {
        return Vec::new();
    };
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    kept
}

#[async_trait]
impl SpawnPort for ScrubbedSpawner {
    async fn run(&self, request: SpawnRequest) -> Result<SpawnOutput, ConnectorError> {
        let mut cmd = tokio::process::Command::new(&request.program);
        cmd.args(&request.args)
            .env_clear()
            .stdin(if request.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for name in BASE_ENV
            .iter()
            .copied()
            .chain(request.env_allowlist.iter().map(String::as_str))
        {
            if let Ok(value) = std::env::var(name) {
                cmd.env(name, value);
            }
        }
        for (k, v) in &request.extra_env {
            cmd.env(k, v);
        }
        if let Some(cwd) = &request.cwd {
            cmd.current_dir(cwd);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| ConnectorError::Io(format!("spawn {}: {e}", request.program.display())))?;
        let stdin_pipe = child.stdin.take();
        let stdin_input = request.stdin;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let max = request.max_stdout_bytes;
        let collect = async {
            let write_stdin = async move {
                if let (Some(input), Some(mut stdin)) = (stdin_input, stdin_pipe) {
                    let _ = stdin.write_all(&input).await;
                    let _ = stdin.shutdown().await;
                }
            };
            // Write stdin and drain both output pipes concurrently inside the timeout so large
            // inputs or stalled children can never deadlock or bypass `timeout_ms`.
            let ((), out, err) = tokio::join!(
                write_stdin,
                read_capped(stdout, max),
                read_capped(stderr, STDERR_CAP)
            );
            let status = child.wait().await;
            (out, err, status)
        };
        match tokio::time::timeout(Duration::from_millis(request.timeout_ms), collect).await {
            Ok((out, err, status)) => {
                let status = status.map_err(|e| ConnectorError::Io(e.to_string()))?;
                Ok(SpawnOutput {
                    exit_code: status.code().unwrap_or(-1),
                    stdout: out,
                    stderr: err,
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
}
