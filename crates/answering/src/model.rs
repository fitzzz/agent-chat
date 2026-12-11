//! Provider-neutral model client used by the in-daemon `ApiWorker`, with Anthropic Messages and
//! OpenAI-compatible Chat Completions HTTP runtimes. Uses a configured API key, team gateway, or
//! local OpenAI-compatible endpoint (Ollama) — never consumer OAuth logins (`D-2`).

use core::fmt;
use std::time::Duration;

use agentchat_ports::AnswerError;
use async_trait::async_trait;
use serde_json::{Value, json};

/// One content block in the provider-neutral transcript.
#[derive(Clone, Debug, PartialEq)]
pub enum Block {
    Text(String),
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        id: String,
        content: String,
        is_error: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    User,
    Assistant,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub role: Role,
    pub blocks: Vec<Block>,
}

impl Message {
    #[must_use]
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            blocks: vec![Block::Text(text.into())],
        }
    }
}

/// JSON-schema described tool offered to the model.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModelRequest {
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
    pub max_tokens: u32,
}

/// Provider completion reason for a model turn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StopReason {
    /// Normal completion (end of turn, stop sequence, or tool call request).
    #[default]
    Complete,
    /// Output was truncated at the provider token limit (`max_tokens` / `length`).
    MaxTokens,
    /// Provider refused to answer (`refusal` / `content_filter`).
    Refusal,
    /// Any other abnormal or incomplete completion reason.
    Incomplete,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModelResponse {
    pub blocks: Vec<Block>,
    pub stop_reason: StopReason,
}

impl ModelResponse {
    #[must_use]
    pub fn text(&self) -> String {
        self.blocks
            .iter()
            .filter_map(|b| match b {
                Block::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("")
    }

    #[must_use]
    pub fn tool_uses(&self) -> Vec<(String, String, Value)> {
        self.blocks
            .iter()
            .filter_map(|b| match b {
                Block::ToolUse { id, name, input } => {
                    Some((id.clone(), name.clone(), input.clone()))
                }
                _ => None,
            })
            .collect()
    }
}

#[async_trait]
pub trait ModelClient: Send + Sync {
    fn id(&self) -> &str;
    async fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, AnswerError>;
}

/// Which HTTP wire dialect a configured endpoint speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelFlavor {
    AnthropicMessages,
    OpenAiChatCompletions,
}

/// Endpoint configuration for an HTTP model runtime.
#[derive(Clone, PartialEq, Eq)]
pub struct ModelEndpoint {
    pub flavor: ModelFlavor,
    /// e.g. `https://api.anthropic.com`, a team gateway, or `http://127.0.0.1:11434` (Ollama).
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout_ms: u64,
}

impl fmt::Debug for ModelEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelEndpoint")
            .field("flavor", &self.flavor)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// reqwest is built with `rustls-no-provider` and panics without a process-wide provider. The
/// composition root normally installs one; this installs the workspace-standard `ring` provider
/// only if none exists (the workspace pins rustls to `ring`; aws-lc is not compiled in).
fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(
            deprecated,
            reason = "rustls 0.23.48 deprecates ring::default_provider (no PQ kx); ring is the workspace-pinned provider"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    }
}

/// HTTP model client speaking either Anthropic Messages or OpenAI-compatible Chat Completions.
#[derive(Debug)]
pub struct HttpModelClient {
    endpoint: ModelEndpoint,
    http: reqwest::Client,
    id: String,
}

impl HttpModelClient {
    pub fn new(endpoint: ModelEndpoint) -> Result<Self, AnswerError> {
        ensure_crypto_provider();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(endpoint.timeout_ms.max(1_000)))
            .build()
            .map_err(|e| AnswerError::Unavailable(format!("http client: {e}")))?;
        let id = match endpoint.flavor {
            ModelFlavor::AnthropicMessages => format!("anthropic:{}", endpoint.model),
            ModelFlavor::OpenAiChatCompletions => format!("openai-compatible:{}", endpoint.model),
        };
        Ok(Self { endpoint, http, id })
    }

    fn endpoint_url(&self) -> String {
        resolve_endpoint_url(&self.endpoint.base_url, self.endpoint.flavor)
    }

    async fn post(&self, url: String, body: Value) -> Result<Value, AnswerError> {
        let mut req = self.http.post(url).json(&body);
        match self.endpoint.flavor {
            ModelFlavor::AnthropicMessages => {
                req = req.header("anthropic-version", "2023-06-01");
                if let Some(key) = &self.endpoint.api_key {
                    req = req.header("x-api-key", key);
                }
            }
            ModelFlavor::OpenAiChatCompletions => {
                if let Some(key) = &self.endpoint.api_key {
                    req = req.bearer_auth(key);
                }
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AnswerError::Inference(format!("request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(AnswerError::Inference(format!(
                "model endpoint returned HTTP {}",
                status.as_u16()
            )));
        }
        let value: Value = resp
            .json()
            .await
            .map_err(|e| AnswerError::Inference(format!("invalid JSON response: {e}")))?;
        Ok(value)
    }
}

#[async_trait]
impl ModelClient for HttpModelClient {
    fn id(&self) -> &str {
        &self.id
    }

    async fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, AnswerError> {
        let url = self.endpoint_url();
        match self.endpoint.flavor {
            ModelFlavor::AnthropicMessages => {
                let body = anthropic_request(&self.endpoint.model, request);
                let value = self.post(url, body).await?;
                parse_anthropic_response(&value)
            }
            ModelFlavor::OpenAiChatCompletions => {
                let body = openai_request(&self.endpoint.model, request);
                let value = self.post(url, body).await?;
                parse_openai_response(&value)
            }
        }
    }
}

/// Resolves the final inference URL without duplicating `/v1` when the configured base URL
/// already carries a versioned prefix (e.g. `https://api.openai.com/v1`,
/// `https://openrouter.ai/api/v1`, `https://generativelanguage.googleapis.com/v1beta/openai`)
/// or the full endpoint suffix.
#[must_use]
pub fn resolve_endpoint_url(base_url: &str, flavor: ModelFlavor) -> String {
    let base = base_url.trim().trim_end_matches('/');
    match flavor {
        ModelFlavor::AnthropicMessages => {
            if base.ends_with("/messages") {
                base.to_string()
            } else if base.ends_with("/v1") {
                format!("{base}/messages")
            } else {
                format!("{base}/v1/messages")
            }
        }
        ModelFlavor::OpenAiChatCompletions => {
            if base.ends_with("/chat/completions") {
                base.to_string()
            } else if base.ends_with("/v1") || base.ends_with("/openai") {
                format!("{base}/chat/completions")
            } else {
                format!("{base}/v1/chat/completions")
            }
        }
    }
}

/// Builds an Anthropic Messages API request body.
#[must_use]
pub fn anthropic_request(model: &str, request: &ModelRequest) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|m| {
            let role = match m.role {
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            let content: Vec<Value> = m
                .blocks
                .iter()
                .map(|b| match b {
                    Block::Text(t) => json!({"type": "text", "text": t}),
                    Block::ToolUse { id, name, input } => {
                        json!({"type": "tool_use", "id": id, "name": name, "input": input})
                    }
                    Block::ToolResult {
                        id,
                        content,
                        is_error,
                    } => json!({
                        "type": "tool_result",
                        "tool_use_id": id,
                        "content": content,
                        "is_error": is_error
                    }),
                })
                .collect();
            json!({"role": role, "content": content})
        })
        .collect();
    let mut body = json!({
        "model": model,
        "max_tokens": request.max_tokens,
        "system": request.system,
        "messages": messages,
    });
    if !request.tools.is_empty() {
        body["tools"] = Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.input_schema
                    })
                })
                .collect(),
        );
    }
    body
}

pub fn parse_anthropic_response(value: &Value) -> Result<ModelResponse, AnswerError> {
    let content = value
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| AnswerError::Inference("missing `content` array".to_string()))?;
    let mut blocks = Vec::new();
    for item in content {
        match item.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = item.get("text").and_then(Value::as_str) {
                    blocks.push(Block::Text(t.to_string()));
                }
            }
            Some("tool_use") => blocks.push(Block::ToolUse {
                id: item
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                name: item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                input: item.get("input").cloned().unwrap_or(Value::Null),
            }),
            _ => {}
        }
    }
    let stop_reason = match value.get("stop_reason").and_then(Value::as_str) {
        None | Some("end_turn" | "stop_sequence" | "tool_use") => StopReason::Complete,
        Some("max_tokens") => StopReason::MaxTokens,
        Some("refusal") => StopReason::Refusal,
        Some(_) => StopReason::Incomplete,
    };
    Ok(ModelResponse {
        blocks,
        stop_reason,
    })
}

/// Builds an OpenAI-compatible Chat Completions request body.
#[must_use]
pub fn openai_request(model: &str, request: &ModelRequest) -> Value {
    let mut messages = vec![json!({"role": "system", "content": request.system})];
    for m in &request.messages {
        match m.role {
            Role::User => {
                let mut text = String::new();
                for b in &m.blocks {
                    match b {
                        Block::Text(t) => text.push_str(t),
                        Block::ToolResult { id, content, .. } => messages
                            .push(json!({"role": "tool", "tool_call_id": id, "content": content})),
                        Block::ToolUse { .. } => {}
                    }
                }
                if !text.is_empty() {
                    messages.push(json!({"role": "user", "content": text}));
                }
            }
            Role::Assistant => {
                let text: String = m
                    .blocks
                    .iter()
                    .filter_map(|b| match b {
                        Block::Text(t) => Some(t.as_str()),
                        _ => None,
                    })
                    .collect();
                let calls: Vec<Value> = m
                    .blocks
                    .iter()
                    .filter_map(|b| match b {
                        Block::ToolUse { id, name, input } => Some(json!({
                            "id": id,
                            "type": "function",
                            "function": {"name": name, "arguments": input.to_string()}
                        })),
                        _ => None,
                    })
                    .collect();
                let mut msg = json!({"role": "assistant", "content": if text.is_empty() { Value::Null } else { Value::String(text) }});
                if !calls.is_empty() {
                    msg["tool_calls"] = Value::Array(calls);
                }
                messages.push(msg);
            }
        }
    }
    let mut body = json!({
        "model": model,
        "max_tokens": request.max_tokens,
        "messages": messages,
    });
    if !request.tools.is_empty() {
        body["tools"] = Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.input_schema
                        }
                    })
                })
                .collect(),
        );
    }
    body
}

pub fn parse_openai_response(value: &Value) -> Result<ModelResponse, AnswerError> {
    let choice = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .ok_or_else(|| AnswerError::Inference("missing `choices[0]`".to_string()))?;
    let message = choice
        .get("message")
        .ok_or_else(|| AnswerError::Inference("missing `choices[0].message`".to_string()))?;
    let mut blocks = Vec::new();
    if let Some(t) = message.get("content").and_then(Value::as_str)
        && !t.is_empty()
    {
        blocks.push(Block::Text(t.to_string()));
    }
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        for call in calls {
            let func = call.get("function").cloned().unwrap_or(Value::Null);
            let args = func
                .get("arguments")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(Value::Object(serde_json::Map::new()));
            blocks.push(Block::ToolUse {
                id: call
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                name: func
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                input: args,
            });
        }
    }
    let has_refusal = message
        .get("refusal")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let stop_reason = if has_refusal {
        StopReason::Refusal
    } else {
        match choice.get("finish_reason").and_then(Value::as_str) {
            None | Some("stop" | "tool_calls" | "function_call") => StopReason::Complete,
            Some("length") => StopReason::MaxTokens,
            Some("content_filter") => StopReason::Refusal,
            Some(_) => StopReason::Incomplete,
        }
    };
    Ok(ModelResponse {
        blocks,
        stop_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> ModelRequest {
        ModelRequest {
            system: "sys".into(),
            messages: vec![
                Message::user_text("q"),
                Message {
                    role: Role::Assistant,
                    blocks: vec![Block::ToolUse {
                        id: "t1".into(),
                        name: "grep".into(),
                        input: json!({"query": "x"}),
                    }],
                },
                Message {
                    role: Role::User,
                    blocks: vec![Block::ToolResult {
                        id: "t1".into(),
                        content: "hit".into(),
                        is_error: false,
                    }],
                },
            ],
            tools: vec![ToolSpec {
                name: "grep",
                description: "d",
                input_schema: json!({"type": "object"}),
            }],
            max_tokens: 100,
        }
    }

    #[test]
    fn anthropic_wire_shape() {
        let body = anthropic_request("m", &sample_request());
        assert_eq!(body["system"], "sys");
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(body["messages"][2]["content"][0]["tool_use_id"], "t1");
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
        let parsed = parse_anthropic_response(&json!({"content": [
            {"type": "text", "text": "hi"},
            {"type": "tool_use", "id": "a", "name": "read_file", "input": {"path": "x"}}
        ]}))
        .unwrap();
        assert_eq!(parsed.text(), "hi");
        assert_eq!(parsed.tool_uses()[0].1, "read_file");
    }

    #[test]
    fn openai_wire_shape() {
        let body = openai_request("m", &sample_request());
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["name"],
            "grep"
        );
        assert_eq!(body["messages"][3]["role"], "tool");
        assert_eq!(body["tools"][0]["function"]["name"], "grep");
        let parsed = parse_openai_response(&json!({"choices": [{"message": {
            "content": null,
            "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "list_files", "arguments": "{}"}}]
        }}]}))
        .unwrap();
        assert_eq!(parsed.tool_uses()[0].0, "c1");
        assert!(parse_openai_response(&json!({})).is_err());
    }

    #[test]
    fn endpoint_debug_redacts_key() {
        let ep = ModelEndpoint {
            flavor: ModelFlavor::AnthropicMessages,
            base_url: "https://api.anthropic.com".into(),
            model: "claude-sonnet-5-5".into(),
            api_key: Some("sk-ant-secret".into()),
            timeout_ms: 30_000,
        };
        assert!(!format!("{ep:?}").contains("sk-ant-secret"));
    }

    #[test]
    fn resolve_endpoint_url_avoids_duplicate_v1_and_handles_full_or_versioned_paths() {
        assert_eq!(
            resolve_endpoint_url("https://api.openai.com", ModelFlavor::OpenAiChatCompletions),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            resolve_endpoint_url(
                "https://api.openai.com/v1",
                ModelFlavor::OpenAiChatCompletions
            ),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            resolve_endpoint_url(
                "https://openrouter.ai/api/v1/",
                ModelFlavor::OpenAiChatCompletions
            ),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert_eq!(
            resolve_endpoint_url(
                "https://generativelanguage.googleapis.com/v1beta/openai",
                ModelFlavor::OpenAiChatCompletions
            ),
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        );
        assert_eq!(
            resolve_endpoint_url(
                "http://localhost:8000/v1/chat/completions",
                ModelFlavor::OpenAiChatCompletions
            ),
            "http://localhost:8000/v1/chat/completions"
        );
        assert_eq!(
            resolve_endpoint_url("https://api.anthropic.com", ModelFlavor::AnthropicMessages),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            resolve_endpoint_url(
                "https://api.anthropic.com/v1/",
                ModelFlavor::AnthropicMessages
            ),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            resolve_endpoint_url(
                "https://proxy.example.com/custom/messages",
                ModelFlavor::AnthropicMessages
            ),
            "https://proxy.example.com/custom/messages"
        );
    }
}
