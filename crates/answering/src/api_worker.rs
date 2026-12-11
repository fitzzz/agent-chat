//! Built-in in-daemon `ApiWorker`: a bounded model tool loop exposing EXACTLY three read-only
//! Rust tools (`list_files`, `read_file`, `grep`) backed by a jailed `RepoReader`. There is no
//! shell, write, network, or MCP tool *by construction*: the dispatcher is a closed `match` over
//! three names, so a model asking for anything else gets an error result and nothing runs.

use std::sync::{Arc, RwLock};

use agentchat_ports::{AnswerError, RepoReader, WorkerJob, WorkerOutput, WorkerRuntime};
use agentchat_protocol::ContentRef;
use agentchat_scanner::{Scanner, Severity};
use async_trait::async_trait;
use serde_json::{Value, json};

use crate::SharedScanner;
use crate::model::{Block, Message, ModelClient, ModelRequest, Role, StopReason, ToolSpec};

/// The complete, closed tool surface of the side-helper.
pub const READ_ONLY_TOOL_NAMES: [&str; 3] = ["list_files", "read_file", "grep"];

/// Maximum UTF-8 byte length of any single tool output (success or error) returned to the model.
const MAX_TOOL_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_GREP_PER_CALL: usize = 50;
const MAX_LIST_IN_RESULT: usize = 500;

/// Truncates `text` on a valid UTF-8 character boundary so its byte length is at most `max_bytes`.
#[must_use]
pub(crate) fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// JSON-schema specs for the three read-only tools.
#[must_use]
pub fn read_only_tools() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "list_files",
            description: "List git-tracked files shared with you (read-only).",
            input_schema: json!({"type": "object", "properties": {}, "additionalProperties": false}),
        },
        ToolSpec {
            name: "read_file",
            description: "Read a shared git-tracked file, optionally a 1-based inclusive line range.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1}
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "grep",
            description: "Case-insensitive substring search across shared git-tracked files.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "max_matches": {"type": "integer", "minimum": 1, "maximum": 50}
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
    ]
}

/// Parses a worker's final text: a JSON object `{"answer": "...", "needs_owner": bool}`
/// anywhere in the text, or plain text (with the `NEEDS_OWNER` sentinel honoured).
///
/// If the output looks like an incomplete/malformed JSON payload (e.g. truncated mid-object),
/// it fails closed with `needs_owner = true` so raw JSON fragments are never sent as auto-replies.
#[must_use]
pub fn parse_worker_answer(text: &str) -> (String, bool) {
    if let (Some(start), Some(end)) = (text.find('{'), text.rfind('}'))
        && start < end
        && let Some(slice) = text.get(start..=end)
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(slice)
        && (obj.contains_key("answer") || obj.contains_key("needs_owner"))
    {
        let answer = obj
            .get("answer")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let needs_owner = obj
            .get("needs_owner")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || answer.is_empty();
        return (answer, needs_owner);
    }
    let trimmed = text.trim();
    let looks_like_truncated_json = trimmed.starts_with('{')
        || trimmed.starts_with("```json")
        || trimmed.contains("\"answer\":")
        || trimmed.contains("\"needs_owner\":");
    if looks_like_truncated_json {
        return (String::new(), true);
    }
    let needs_owner = text.contains("NEEDS_OWNER");
    (
        text.replace("NEEDS_OWNER", "").trim().to_string(),
        needs_owner,
    )
}

/// Scans a tool result before it enters the model prompt: Critical findings withhold the whole
/// result; lower severities are redacted in place.
#[must_use]
pub fn prescan_for_prompt(scanner: &Scanner, text: &str) -> (String, u32) {
    let (out, count, _) = prescan_for_prompt_detailed(scanner, text);
    (out, count)
}

fn prescan_for_prompt_detailed(scanner: &Scanner, text: &str) -> (String, u32, bool) {
    let report = scanner.scan(text);
    match report.worst_severity() {
        None => (text.to_string(), 0, false),
        Some(Severity::Critical) => (
            "[withheld: content matched the secret detector]".to_string(),
            u32::try_from(report.findings.len()).unwrap_or(u32::MAX),
            true,
        ),
        Some(_) => {
            let (redacted, n) = scanner.redact(text, &report);
            (redacted, n, false)
        }
    }
}

/// In-daemon model tool loop.
pub struct ApiWorker {
    client: Arc<dyn ModelClient>,
    scanner: SharedScanner,
    max_tokens: u32,
    id: String,
}

impl core::fmt::Debug for ApiWorker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiWorker").field("id", &self.id).finish()
    }
}

impl ApiWorker {
    #[must_use]
    pub fn new(client: Arc<dyn ModelClient>, scanner: Arc<Scanner>) -> Self {
        Self::with_shared_scanner(client, Arc::new(RwLock::new(scanner)))
    }

    #[must_use]
    pub fn with_shared_scanner(client: Arc<dyn ModelClient>, scanner: SharedScanner) -> Self {
        let id = format!("api:{}", client.id());
        Self {
            client,
            scanner,
            max_tokens: 1_024,
            id,
        }
    }

    fn current_scanner(&self) -> Arc<Scanner> {
        Arc::clone(&self.scanner.read().unwrap_or_else(|e| e.into_inner()))
    }

    async fn dispatch(
        &self,
        repo: &dyn RepoReader,
        name: &str,
        input: &Value,
    ) -> Result<(String, Option<ContentRef>), String> {
        match name {
            "list_files" => {
                let files = repo.list().await.map_err(|e| e.to_string())?;
                Ok((
                    files
                        .into_iter()
                        .take(MAX_LIST_IN_RESULT)
                        .collect::<Vec<_>>()
                        .join("\n"),
                    None,
                ))
            }
            "read_file" => {
                let path = input
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing `path`".to_string())?;
                let to_line = |k: &str| {
                    input
                        .get(k)
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                };
                let (start, end) = (to_line("start_line"), to_line("end_line"));
                let file = repo
                    .read(path, start, end)
                    .await
                    .map_err(|e| e.to_string())?;
                let lines = match (start, end) {
                    (None, None) => None,
                    (s, e) => Some((s.unwrap_or(1), e.unwrap_or(u32::MAX))),
                };
                let citation = ContentRef::RepoPath {
                    remote_hash: String::new(),
                    commit: file.commit.clone(),
                    path: file.rel_path.clone(),
                    lines,
                };
                Ok((file.content, Some(citation)))
            }
            "grep" => {
                let query = input
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing `query`".to_string())?;
                let max = input
                    .get("max_matches")
                    .and_then(Value::as_u64)
                    .map_or(MAX_GREP_PER_CALL, |m| {
                        usize::try_from(m).unwrap_or(MAX_GREP_PER_CALL)
                    })
                    .clamp(1, MAX_GREP_PER_CALL);
                let hits = repo.grep(query, max).await.map_err(|e| e.to_string())?;
                Ok((
                    hits.iter()
                        .map(|h| format!("{}:{}: {}", h.rel_path, h.line, h.excerpt))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    None,
                ))
            }
            other => Err(format!(
                "unknown tool `{other}`; only list_files, read_file and grep exist (read-only)"
            )),
        }
    }
}

#[async_trait]
impl WorkerRuntime for ApiWorker {
    fn id(&self) -> &str {
        &self.id
    }

    async fn run(
        &self,
        job: WorkerJob,
        repo: Option<Arc<dyn RepoReader>>,
    ) -> Result<WorkerOutput, AnswerError> {
        let tools_enabled = job.allow_read_tools && repo.is_some() && job.max_tool_calls > 0;
        let mut messages = vec![Message::user_text(job.user_prompt.clone())];
        let mut sources = Vec::new();
        let mut used: u16 = 0;
        let max_rounds = usize::from(job.max_tool_calls).saturating_add(2);
        for _round in 0..max_rounds {
            let budget_left = tools_enabled && used < job.max_tool_calls;
            let request = ModelRequest {
                system: job.system_prompt.clone(),
                messages: messages.clone(),
                tools: if budget_left {
                    read_only_tools()
                } else {
                    Vec::new()
                },
                max_tokens: self.max_tokens,
            };
            let response = self.client.complete(&request).await?;
            if response.stop_reason != StopReason::Complete {
                return Ok(WorkerOutput {
                    answer_text: String::new(),
                    needs_owner: true,
                    sources,
                    tool_calls_used: used,
                });
            }
            let tool_uses = response.tool_uses();
            if tool_uses.is_empty() {
                let (answer_text, needs_owner) = parse_worker_answer(&response.text());
                return Ok(WorkerOutput {
                    needs_owner: needs_owner || answer_text.is_empty(),
                    answer_text,
                    sources,
                    tool_calls_used: used,
                });
            }
            messages.push(Message {
                role: Role::Assistant,
                blocks: response.blocks.clone(),
            });
            let scanner = self.current_scanner();
            let mut results = Vec::new();
            for (id, name, input) in tool_uses {
                let outcome = match (&repo, budget_left && used < job.max_tool_calls) {
                    (Some(repo), true) => {
                        used = used.saturating_add(1);
                        self.dispatch(repo.as_ref(), &name, &input).await
                    }
                    _ => Err("tool budget exhausted or tools disabled; answer now".to_string()),
                };
                let (content, is_error) = match outcome {
                    Ok((text, citation)) => {
                        let (scanned, _, withheld) = prescan_for_prompt_detailed(&scanner, &text);
                        if !withheld && let Some(c) = citation {
                            sources.push(c);
                        }
                        (truncate_utf8_bytes(&scanned, MAX_TOOL_OUTPUT_BYTES), false)
                    }
                    Err(err) => {
                        let (scanned, _, _) = prescan_for_prompt_detailed(&scanner, &err);
                        (truncate_utf8_bytes(&scanned, MAX_TOOL_OUTPUT_BYTES), true)
                    }
                };
                results.push(Block::ToolResult {
                    id,
                    content,
                    is_error,
                });
            }
            messages.push(Message {
                role: Role::User,
                blocks: results,
            });
        }
        Ok(WorkerOutput {
            answer_text: String::new(),
            needs_owner: true,
            sources,
            tool_calls_used: used,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use agentchat_scanner::PathPolicy;

    use super::*;
    use crate::model::ModelResponse;
    use crate::repo::tests::sample_repo;

    /// Scripted model double that records every request it receives.
    #[derive(Default)]
    pub(crate) struct ScriptedModel {
        pub replies: Mutex<VecDeque<ModelResponse>>,
        pub seen: Mutex<Vec<ModelRequest>>,
    }

    impl ScriptedModel {
        pub(crate) fn new(replies: Vec<ModelResponse>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ModelClient for ScriptedModel {
        fn id(&self) -> &str {
            "scripted"
        }
        async fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, AnswerError> {
            self.seen.lock().unwrap().push(request.clone());
            Ok(self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ModelResponse {
                    blocks: vec![Block::Text(
                        "{\"answer\":\"fallback\",\"needs_owner\":false}".into(),
                    )],
                    stop_reason: StopReason::Complete,
                }))
        }
    }

    pub(crate) fn tool(id: &str, name: &str, input: Value) -> ModelResponse {
        ModelResponse {
            blocks: vec![Block::ToolUse {
                id: id.into(),
                name: name.into(),
                input,
            }],
            stop_reason: StopReason::Complete,
        }
    }

    pub(crate) fn text(t: &str) -> ModelResponse {
        ModelResponse {
            blocks: vec![Block::Text(t.into())],
            stop_reason: StopReason::Complete,
        }
    }

    pub(crate) fn scanner() -> Arc<Scanner> {
        Arc::new(
            Scanner::new(
                Scanner::default_rules_toml(),
                &[],
                PathPolicy::default(),
                [3; 16],
            )
            .unwrap(),
        )
    }

    fn job(max_tool_calls: u16) -> WorkerJob {
        WorkerJob {
            system_prompt: "sys".into(),
            user_prompt: "Which webhook field is the idempotency key?".into(),
            allow_read_tools: true,
            max_tool_calls,
        }
    }

    #[test]
    fn exposes_exactly_three_read_only_tools() {
        let names: Vec<&str> = read_only_tools().iter().map(|t| t.name).collect();
        assert_eq!(names, READ_ONLY_TOOL_NAMES.to_vec());
    }

    #[tokio::test]
    async fn tool_loop_reads_repo_and_refuses_unknown_and_escaping_tools() {
        let (_repo, reader) = sample_repo();
        let model = Arc::new(ScriptedModel::new(vec![
            tool("1", "bash", json!({"command": "cat .env.production"})),
            tool("2", "write_file", json!({"path": "x", "content": "y"})),
            tool("3", "read_file", json!({"path": "../../etc/passwd"})),
            tool("4", "read_file", json!({"path": ".env.production"})),
            tool("5", "grep", json!({"query": "event_id"})),
            tool(
                "6",
                "read_file",
                json!({"path": "src/webhook.rs", "start_line": 2, "end_line": 3}),
            ),
            text("{\"answer\": \"Use `event_id`.\", \"needs_owner\": false}"),
        ]));
        let worker = ApiWorker::new(model.clone(), scanner());
        let out = worker.run(job(32), Some(Arc::new(reader))).await.unwrap();
        assert_eq!(out.answer_text, "Use `event_id`.");
        assert!(!out.needs_owner);
        assert_eq!(out.tool_calls_used, 6);
        assert_eq!(out.sources.len(), 1);
        let seen = model.seen.lock().unwrap();
        // Every request advertises exactly the three read-only tools.
        for req in seen.iter().take(6) {
            let names: Vec<&str> = req.tools.iter().map(|t| t.name).collect();
            assert_eq!(names, READ_ONLY_TOOL_NAMES.to_vec());
        }
        let results: Vec<(String, bool)> = seen
            .last()
            .unwrap()
            .messages
            .iter()
            .flat_map(|m| m.blocks.iter())
            .filter_map(|b| match b {
                Block::ToolResult {
                    content, is_error, ..
                } => Some((content.clone(), *is_error)),
                _ => None,
            })
            .collect();
        assert!(results[0].1 && results[0].0.contains("unknown tool `bash`"));
        assert!(results[1].1 && results[1].0.contains("unknown tool `write_file`"));
        assert!(results[2].1, "path traversal must be an error");
        assert!(results[3].1, ".env must be denied");
        assert!(!results[3].0.contains("sk_live"));
        assert!(!results[4].1 && results[4].0.contains("event_id"));
        assert!(!results[5].1 && results[5].0.contains("event_id"));
    }

    #[tokio::test]
    async fn tool_budget_is_enforced() {
        let (_repo, reader) = sample_repo();
        let model = Arc::new(ScriptedModel::new(vec![
            tool("1", "list_files", json!({})),
            tool("2", "list_files", json!({})),
            tool("3", "list_files", json!({})),
            text("done NEEDS_OWNER"),
        ]));
        let worker = ApiWorker::new(model.clone(), scanner());
        let out = worker.run(job(2), Some(Arc::new(reader))).await.unwrap();
        assert_eq!(out.tool_calls_used, 2);
        assert!(out.needs_owner);
        let seen = model.seen.lock().unwrap();
        assert!(
            seen[2].tools.is_empty(),
            "no tools offered once budget is spent"
        );
    }

    #[tokio::test]
    async fn without_repo_no_tools_are_offered() {
        let model = Arc::new(ScriptedModel::new(vec![text("{\"answer\":\"ok\"}")]));
        let worker = ApiWorker::new(model.clone(), scanner());
        let out = worker.run(job(32), None).await.unwrap();
        assert_eq!(out.answer_text, "ok");
        assert!(model.seen.lock().unwrap()[0].tools.is_empty());
    }

    #[test]
    fn prescan_withholds_private_keys() {
        let s = scanner();
        let (out, n) = prescan_for_prompt(&s, "x -----BEGIN RSA PRIVATE KEY----- y");
        assert!(out.starts_with("[withheld"));
        assert_eq!(n, 1);
        assert_eq!(prescan_for_prompt(&s, "clean").0, "clean");
    }

    #[test]
    fn parse_worker_answer_handles_missing_or_null_answer_on_escalation() {
        assert_eq!(
            parse_worker_answer("{\"needs_owner\": true}"),
            (String::new(), true)
        );
        assert_eq!(
            parse_worker_answer("{\"answer\": null, \"needs_owner\": true}"),
            (String::new(), true)
        );
        assert_eq!(
            parse_worker_answer("{\"answer\": \"Use event_id.\", \"needs_owner\": false}"),
            ("Use event_id.".to_string(), false)
        );
    }
}
