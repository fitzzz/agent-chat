//! Optional Mode 2 side-helper workers that shell out to a local agent CLI (`CliWorker`) or an
//! ACP agent through the one-shot `acp-proxy` contract (`AcpWorker`). Both MUST run inside
//! `platform-api::Sandbox::wrap` and hard-refuse when `sandbox.strength() < Filesystem`.

use std::path::PathBuf;
use std::sync::Arc;

use agentchat_connector_api::{SpawnPort, SpawnRequest};
use agentchat_platform_api::{Sandbox, SandboxPolicy, SandboxStrength, SandboxedCommand};
use agentchat_ports::{AnswerError, RepoReader, WorkerJob, WorkerOutput, WorkerRuntime};
use async_trait::async_trait;
use serde_json::json;

use crate::api_worker::parse_worker_answer;

const MAX_WORKER_STDOUT: usize = 256 * 1024;

/// Wire contract spoken on the worker's stdin/stdout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxedWorkerKind {
    /// Plain-text prompt on stdin; final answer (JSON `{answer, needs_owner}` or text) on stdout.
    Cli,
    /// One JSON request line on stdin (`agentchat acp-proxy --oneshot` contract); JSON answer out.
    Acp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxedWorkerSpec {
    pub kind: SandboxedWorkerKind,
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Bound read-only into the sandbox and used as the working directory.
    pub repo_root: Option<PathBuf>,
    pub env_allowlist: Vec<String>,
    pub timeout_ms: u64,
}

/// Sandboxed `CliWorker` / `AcpWorker` runtime.
pub struct SandboxedWorker {
    spec: SandboxedWorkerSpec,
    sandbox: Arc<dyn Sandbox>,
    spawner: Arc<dyn SpawnPort>,
    id: String,
}

impl core::fmt::Debug for SandboxedWorker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SandboxedWorker")
            .field("id", &self.id)
            .field("strength", &self.sandbox.strength())
            .finish()
    }
}

impl SandboxedWorker {
    #[must_use]
    pub fn new(
        spec: SandboxedWorkerSpec,
        sandbox: Arc<dyn Sandbox>,
        spawner: Arc<dyn SpawnPort>,
    ) -> Self {
        let prefix = match spec.kind {
            SandboxedWorkerKind::Cli => "cli",
            SandboxedWorkerKind::Acp => "acp",
        };
        let id = format!("{prefix}:{}", spec.program.display());
        Self {
            spec,
            sandbox,
            spawner,
            id,
        }
    }

    /// `Err(InsufficientSandbox)` unless the platform sandbox confines the filesystem.
    pub fn check_sandbox(&self) -> Result<SandboxStrength, AnswerError> {
        let strength = self.sandbox.strength();
        if strength < SandboxStrength::Filesystem {
            return Err(AnswerError::InsufficientSandbox(format!(
                "{} requires at least a filesystem sandbox (have {strength:?})",
                self.id
            )));
        }
        Ok(strength)
    }
}

#[async_trait]
impl WorkerRuntime for SandboxedWorker {
    fn id(&self) -> &str {
        &self.id
    }

    async fn run(
        &self,
        job: WorkerJob,
        _repo: Option<Arc<dyn RepoReader>>,
    ) -> Result<WorkerOutput, AnswerError> {
        self.check_sandbox()?;
        let command = SandboxedCommand {
            program: self.spec.program.clone(),
            args: self.spec.args.clone(),
            cwd: self.spec.repo_root.clone(),
            env: Vec::new(),
        };
        let policy = SandboxPolicy {
            ro_binds: self.spec.repo_root.iter().cloned().collect(),
            rw_binds: Vec::new(),
            // The agent CLI must reach its model endpoint; the filesystem stays read-only.
            allow_network: true,
            tmpfs_home: true,
        };
        let wrapped = self
            .sandbox
            .wrap(command, &policy)
            .map_err(|e| AnswerError::InsufficientSandbox(e.to_string()))?;
        let stdin = match self.spec.kind {
            SandboxedWorkerKind::Cli => format!(
                "{}\n\n{}\n\nReply with JSON {{\"answer\": string, \"needs_owner\": bool}}. Do not modify any file.",
                job.system_prompt, job.user_prompt
            ),
            SandboxedWorkerKind::Acp => {
                let mut line = json!({
                    "system": job.system_prompt,
                    "prompt": job.user_prompt,
                    "read_only": true,
                    "max_tool_calls": job.max_tool_calls,
                })
                .to_string();
                line.push('\n');
                line
            }
        };
        let output = self
            .spawner
            .run(SpawnRequest {
                program: wrapped.program,
                args: wrapped.args,
                cwd: wrapped.cwd,
                env_allowlist: self.spec.env_allowlist.clone(),
                extra_env: wrapped.env,
                stdin: Some(stdin.into_bytes()),
                timeout_ms: self.spec.timeout_ms,
                max_stdout_bytes: MAX_WORKER_STDOUT,
            })
            .await
            .map_err(|e| AnswerError::Unavailable(e.to_string()))?;
        if output.timed_out {
            return Err(AnswerError::Inference(format!("{} timed out", self.id)));
        }
        if output.exit_code != 0 {
            return Err(AnswerError::Inference(format!(
                "{} exited with status {}",
                self.id, output.exit_code
            )));
        }
        let (answer_text, needs_owner) =
            parse_worker_answer(&String::from_utf8_lossy(&output.stdout));
        Ok(WorkerOutput {
            needs_owner: needs_owner || answer_text.is_empty(),
            answer_text,
            sources: Vec::new(),
            tool_calls_used: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use agentchat_connector_api::SpawnOutput;
    use agentchat_testkit::{FakeSandbox, FakeSpawner};

    use super::*;

    fn spec(kind: SandboxedWorkerKind) -> SandboxedWorkerSpec {
        SandboxedWorkerSpec {
            kind,
            program: PathBuf::from("claude"),
            args: vec!["-p".into()],
            repo_root: Some(PathBuf::from("/repo")),
            env_allowlist: vec!["ANTHROPIC_API_KEY".into()],
            timeout_ms: 60_000,
        }
    }

    fn job() -> WorkerJob {
        WorkerJob {
            system_prompt: "sys".into(),
            user_prompt: "q".into(),
            allow_read_tools: true,
            max_tool_calls: 8,
        }
    }

    #[tokio::test]
    async fn cli_and_acp_workers_hard_refuse_without_filesystem_sandbox() {
        for kind in [SandboxedWorkerKind::Cli, SandboxedWorkerKind::Acp] {
            let spawner = Arc::new(FakeSpawner::default());
            let worker = SandboxedWorker::new(
                spec(kind),
                Arc::new(FakeSandbox {
                    strength: SandboxStrength::None,
                }),
                spawner.clone(),
            );
            let err = worker.run(job(), None).await.unwrap_err();
            assert!(matches!(err, AnswerError::InsufficientSandbox(_)));
            assert!(spawner.calls.lock().unwrap().is_empty(), "must never spawn");
        }
    }

    #[tokio::test]
    async fn cli_worker_runs_wrapped_with_read_only_policy() {
        let spawner = Arc::new(FakeSpawner::default());
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: b"{\"answer\": \"Use event_id\", \"needs_owner\": false}".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        });
        let worker = SandboxedWorker::new(
            spec(SandboxedWorkerKind::Cli),
            Arc::new(FakeSandbox {
                strength: SandboxStrength::Filesystem,
            }),
            spawner.clone(),
        );
        let out = worker.run(job(), None).await.unwrap();
        assert_eq!(out.answer_text, "Use event_id");
        let calls = spawner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].env_allowlist,
            vec!["ANTHROPIC_API_KEY".to_string()]
        );
        assert!(
            String::from_utf8_lossy(calls[0].stdin.as_deref().unwrap()).contains("Do not modify")
        );
    }

    #[tokio::test]
    async fn acp_worker_speaks_json_and_surfaces_failures() {
        let spawner = Arc::new(FakeSpawner::default());
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 3,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
        });
        let worker = SandboxedWorker::new(
            spec(SandboxedWorkerKind::Acp),
            Arc::new(FakeSandbox {
                strength: SandboxStrength::Full,
            }),
            spawner.clone(),
        );
        assert!(matches!(
            worker.run(job(), None).await,
            Err(AnswerError::Inference(_))
        ));
        let stdin = spawner.calls.lock().unwrap()[0].stdin.clone().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&stdin).unwrap();
        assert_eq!(v["read_only"], true);
    }
}
