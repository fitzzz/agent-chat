//! `MockModel`: a pure-Rust Axum server on `127.0.0.1:0` speaking the Anthropic Messages API
//! (`POST /v1/messages`, JSON + SSE `tool_use`) and the OpenAI Responses (`POST /v1/responses`)
//! and Chat Completions (`POST /v1/chat/completions`) APIs, driven by deterministic scripted
//! turns at $0.00 LLM spend.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::MockModelError;

/// One scripted assistant turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScriptedTurn {
    Text { text: String },
    ToolUse { name: String, input: Value },
}

/// A deterministic scenario: turns are served in order; once exhausted, `fallback` repeats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scenario {
    pub name: String,
    #[serde(default)]
    pub turns: Vec<ScriptedTurn>,
    #[serde(default = "default_fallback")]
    pub fallback: ScriptedTurn,
}

fn default_fallback() -> ScriptedTurn {
    ScriptedTurn::Text {
        text: "MockModel: no scripted turn left.".to_string(),
    }
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            name: "default".to_string(),
            turns: Vec::new(),
            fallback: default_fallback(),
        }
    }
}

/// Maximum number of recent requests retained in memory by [`MockServerHandle`].
pub const MAX_RECORDED_REQUESTS: usize = 128;

/// Default valid `TaskId` placeholder used by [`Scenario::inbox_then_reply`] when no live
/// `tk_...` ticket is present in the incoming conversation history.
pub const DEFAULT_MOCK_TICKET: &str = "tk_00000000000000000000000000";

impl Scenario {
    /// The canonical Tier-2 "true live idle wake" script: read the inbox, then reply.
    ///
    /// When served against a harness conversation whose prior `inbox` tool result contains a
    /// real `tk_...` ticket, the mock substitutes that ticket into the `reply` arguments and
    /// adapts tool names to the harness's advertised `tools` list.
    #[must_use]
    pub fn inbox_then_reply() -> Self {
        Self::inbox_then_reply_for(DEFAULT_MOCK_TICKET)
    }

    /// Like [`Self::inbox_then_reply`], pre-populated with a specific validated `ticket`.
    #[must_use]
    pub fn inbox_then_reply_for(ticket: &str) -> Self {
        Self {
            name: "inbox_then_reply".to_string(),
            turns: vec![
                ScriptedTurn::ToolUse {
                    name: "agentchat_inbox".to_string(),
                    input: json!({}),
                },
                ScriptedTurn::ToolUse {
                    name: "agentchat_reply".to_string(),
                    input: json!({
                        "ticket": ticket,
                        "text": "Acknowledged by MockModel.",
                    }),
                },
                ScriptedTurn::Text {
                    text: "Done.".to_string(),
                },
            ],
            fallback: default_fallback(),
        }
    }
}

/// One request the mock received (for contract assertions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedRequest {
    pub api: String,
    pub model: Option<String>,
    pub stream: bool,
    pub body: Value,
}

#[derive(Debug)]
struct Inner {
    queue: VecDeque<ScriptedTurn>,
    fallback: ScriptedTurn,
    requests: VecDeque<RecordedRequest>,
    counter: u64,
}

#[derive(Clone, Debug)]
struct AppState(Arc<Mutex<Inner>>);

fn is_crockford_base32(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z')
}

/// Finds the last `tk_<26 Crockford base32>` ticket identifier in a string.
fn find_last_ticket_in_str(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut found: Option<String> = None;
    let mut i = 0;
    while i + 29 <= bytes.len() {
        if &bytes[i..i + 3] == b"tk_" {
            let tail = &bytes[i + 3..i + 29];
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let next_ok = i + 29 == bytes.len() || !bytes[i + 29].is_ascii_alphanumeric();
            if prev_ok && next_ok && tail.iter().all(|&b| is_crockford_base32(b)) {
                found = Some(s[i..i + 29].to_string());
                i += 29;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// Walks a request JSON payload (`messages` / `input`) and extracts the last `tk_...` ticket.
fn extract_latest_ticket(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => find_last_ticket_in_str(s),
        Value::Array(items) => {
            let mut found = None;
            for item in items {
                if let Some(t) = extract_latest_ticket(item) {
                    found = Some(t);
                }
            }
            found
        }
        Value::Object(map) => {
            let mut found = None;
            for (k, v) in map {
                if k == "tools" {
                    continue;
                }
                if let Some(t) = extract_latest_ticket(v) {
                    found = Some(t);
                }
            }
            found
        }
        _ => None,
    }
}

/// Adapts a scripted tool name (e.g. `agentchat_inbox` / `agentchat_reply`) to the exact
/// tool name advertised in `req["tools"]` when the harness uses another naming convention
/// (such as bare `inbox`/`reply` or `mcp__agentchat__reply`).
fn resolve_advertised_tool_name(scripted: &str, req: &Value) -> String {
    let Some(tools) = req.get("tools").and_then(Value::as_array) else {
        return scripted.to_string();
    };
    let advertised: Vec<&str> = tools
        .iter()
        .filter_map(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .or_else(|| t.pointer("/function/name").and_then(Value::as_str))
        })
        .collect();
    if advertised.contains(&scripted) {
        return scripted.to_string();
    }
    let suffix = scripted
        .strip_prefix("agentchat_")
        .or_else(|| scripted.rsplit("__").next())
        .unwrap_or(scripted);
    if let Some(exact) = advertised.iter().find(|&&n| n == suffix) {
        return (*exact).to_string();
    }
    if let Some(prefixed) = advertised.iter().find(|&&n| {
        n.ends_with(&format!("_{suffix}"))
            || n.ends_with(&format!("__{suffix}"))
            || n.ends_with(&format!(".{suffix}"))
    }) {
        return (*prefixed).to_string();
    }
    scripted.to_string()
}

fn adapt_turn_for_request(turn: ScriptedTurn, req: &Value) -> ScriptedTurn {
    match turn {
        ScriptedTurn::Text { text } => ScriptedTurn::Text { text },
        ScriptedTurn::ToolUse { name, mut input } => {
            let resolved_name = resolve_advertised_tool_name(&name, req);
            let is_reply = resolved_name == "reply"
                || resolved_name.ends_with("_reply")
                || resolved_name.ends_with("__reply")
                || name == "reply"
                || name.ends_with("_reply");
            if is_reply
                && let Some(obj) = input.as_object_mut()
                && let Some(ticket) = extract_latest_ticket(req)
            {
                obj.insert("ticket".to_string(), Value::String(ticket));
            }
            ScriptedTurn::ToolUse {
                name: resolved_name,
                input,
            }
        }
    }
}

impl AppState {
    fn next(&self, api: &str, body: &Value) -> (ScriptedTurn, u64) {
        let mut inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.counter += 1;
        if inner.requests.len() >= MAX_RECORDED_REQUESTS {
            inner.requests.pop_front();
        }
        inner.requests.push_back(RecordedRequest {
            api: api.to_string(),
            model: body
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string),
            stream: body.get("stream").and_then(Value::as_bool).unwrap_or(false),
            body: body.clone(),
        });
        let raw_turn = inner
            .queue
            .pop_front()
            .unwrap_or_else(|| inner.fallback.clone());
        let turn = adapt_turn_for_request(raw_turn, body);
        (turn, inner.counter)
    }
}

/// Configuration for [`start_mock_server`].
#[derive(Clone, Debug, Default)]
pub struct MockModelConfig {
    /// Bind address; empty means `127.0.0.1:0`. Non-loopback addresses are refused.
    pub bind_addr: String,
    pub scenario: Scenario,
    /// When `true`, exposes `GET /__mock/requests` on the loopback server. Disabled by default
    /// so recorded prompts are only accessible in-process via [`MockServerHandle::requests`].
    pub expose_requests_endpoint: bool,
}

/// A running mock server.
#[derive(Debug)]
pub struct MockServerHandle {
    pub addr: SocketAddr,
    state: AppState,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockServerHandle {
    /// `http://127.0.0.1:<port>` — point `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` here.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    #[must_use]
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .requests
            .iter()
            .cloned()
            .collect()
    }

    /// Replaces the remaining scripted turns and clears prior recorded request history.
    pub fn load(&self, scenario: Scenario) {
        let mut inner = self
            .state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.queue = scenario.turns.into();
        inner.fallback = scenario.fallback;
        inner.requests.clear();
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }
}

/// Starts the mock on a loopback address and returns once it is accepting connections.
pub async fn start_mock_server(cfg: MockModelConfig) -> Result<MockServerHandle, MockModelError> {
    let bind = if cfg.bind_addr.is_empty() {
        "127.0.0.1:0".to_string()
    } else {
        cfg.bind_addr.clone()
    };
    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| MockModelError::Server(format!("bad bind address `{bind}`: {e}")))?;
    if !addr.ip().is_loopback() {
        return Err(MockModelError::Server(
            "MockModel only binds loopback addresses".to_string(),
        ));
    }
    let state = AppState(Arc::new(Mutex::new(Inner {
        queue: cfg.scenario.turns.into(),
        fallback: cfg.scenario.fallback,
        requests: VecDeque::new(),
        counter: 0,
    })));
    let mut app = Router::new()
        .route("/v1/messages", post(anthropic_messages))
        .route("/messages", post(anthropic_messages))
        .route("/v1/responses", post(openai_responses))
        .route("/responses", post(openai_responses))
        .route("/v1/chat/completions", post(openai_chat))
        .route("/chat/completions", post(openai_chat))
        .route("/v1/models", get(models))
        .route("/models", get(models));
    if cfg.expose_requests_endpoint {
        app = app.route("/__mock/requests", get(recorded));
    }
    let app = app.with_state(state.clone());
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| MockModelError::Server(e.to_string()))?;
    let addr = listener
        .local_addr()
        .map_err(|e| MockModelError::Server(e.to_string()))?;
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    Ok(MockServerHandle {
        addr,
        state,
        shutdown: Some(tx),
        task,
    })
}

fn sse_response(body: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert("x-mock-cost-usd", HeaderValue::from_static("0.00"));
    (StatusCode::OK, headers, body).into_response()
}

fn json_response(value: &Value) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert("x-mock-cost-usd", HeaderValue::from_static("0.00"));
    (StatusCode::OK, headers, value.to_string()).into_response()
}

fn sse_event(out: &mut String, event: Option<&str>, data: &Value) {
    if let Some(name) = event {
        out.push_str("event: ");
        out.push_str(name);
        out.push('\n');
    }
    out.push_str("data: ");
    out.push_str(&data.to_string());
    out.push_str("\n\n");
}

/// Splits text into small deltas so clients exercise real incremental parsing.
fn chunks(text: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(size.max(1))
        .map(|c| c.iter().collect())
        .collect()
}

fn bad_request(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        json!({ "type": "error", "error": { "type": "invalid_request_error", "message": msg } })
            .to_string(),
    )
        .into_response()
}

async fn anthropic_messages(State(state): State<AppState>, body: String) -> Response {
    let Ok(req) = serde_json::from_str::<Value>(&body) else {
        return bad_request("body is not JSON");
    };
    if req.get("messages").and_then(Value::as_array).is_none() {
        return bad_request("`messages` is required");
    }
    let model = req
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("mock-model")
        .to_string();
    let stream = req.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let (turn, n) = state.next("anthropic.messages", &req);
    let id = format!("msg_mock_{n:06}");
    let (block, stop_reason) = match &turn {
        ScriptedTurn::Text { text } => (json!({ "type": "text", "text": text }), "end_turn"),
        ScriptedTurn::ToolUse { name, input } => (
            json!({ "type": "tool_use", "id": format!("toolu_mock_{n:06}"), "name": name, "input": input }),
            "tool_use",
        ),
    };
    let usage = json!({ "input_tokens": 0, "output_tokens": 0 });
    if !stream {
        return json_response(&json!({
            "id": id, "type": "message", "role": "assistant", "model": model,
            "content": [block], "stop_reason": stop_reason, "stop_sequence": null, "usage": usage,
        }));
    }
    let mut out = String::new();
    sse_event(
        &mut out,
        Some("message_start"),
        &json!({
            "type": "message_start",
            "message": { "id": id, "type": "message", "role": "assistant", "model": model,
                         "content": [], "stop_reason": null, "stop_sequence": null, "usage": usage },
        }),
    );
    match &turn {
        ScriptedTurn::Text { text } => {
            sse_event(
                &mut out,
                Some("content_block_start"),
                &json!({
                    "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" },
                }),
            );
            for piece in chunks(text, 8) {
                sse_event(
                    &mut out,
                    Some("content_block_delta"),
                    &json!({
                        "type": "content_block_delta", "index": 0,
                        "delta": { "type": "text_delta", "text": piece },
                    }),
                );
            }
        }
        ScriptedTurn::ToolUse { name, input } => {
            sse_event(
                &mut out,
                Some("content_block_start"),
                &json!({
                    "type": "content_block_start", "index": 0,
                    "content_block": { "type": "tool_use", "id": format!("toolu_mock_{n:06}"), "name": name, "input": {} },
                }),
            );
            for piece in chunks(&input.to_string(), 5) {
                sse_event(
                    &mut out,
                    Some("content_block_delta"),
                    &json!({
                        "type": "content_block_delta", "index": 0,
                        "delta": { "type": "input_json_delta", "partial_json": piece },
                    }),
                );
            }
        }
    }
    sse_event(
        &mut out,
        Some("content_block_stop"),
        &json!({ "type": "content_block_stop", "index": 0 }),
    );
    sse_event(
        &mut out,
        Some("message_delta"),
        &json!({
            "type": "message_delta",
            "delta": { "stop_reason": stop_reason, "stop_sequence": null },
            "usage": { "output_tokens": 0 },
        }),
    );
    sse_event(
        &mut out,
        Some("message_stop"),
        &json!({ "type": "message_stop" }),
    );
    sse_response(out)
}

async fn openai_responses(State(state): State<AppState>, body: String) -> Response {
    let Ok(req) = serde_json::from_str::<Value>(&body) else {
        return bad_request("body is not JSON");
    };
    if req.get("input").is_none() {
        return bad_request("`input` is required");
    }
    let model = req
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("mock-model")
        .to_string();
    let stream = req.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let (turn, n) = state.next("openai.responses", &req);
    let id = format!("resp_mock_{n:06}");
    let item = match &turn {
        ScriptedTurn::Text { text } => json!({
            "type": "message", "id": format!("msg_mock_{n:06}"), "status": "completed", "role": "assistant",
            "content": [{ "type": "output_text", "text": text, "annotations": [] }],
        }),
        ScriptedTurn::ToolUse { name, input } => json!({
            "type": "function_call", "id": format!("fc_mock_{n:06}"), "call_id": format!("call_mock_{n:06}"),
            "name": name, "arguments": input.to_string(), "status": "completed",
        }),
    };
    let usage = json!({ "input_tokens": 0, "output_tokens": 0, "total_tokens": 0 });
    let response = json!({
        "id": id, "object": "response", "status": "completed", "model": model,
        "output": [item.clone()], "usage": usage,
    });
    if !stream {
        return json_response(&response);
    }
    let mut out = String::new();
    let mut seq = 0u64;
    let mut emit = |out: &mut String, name: &str, mut data: Value| {
        data["type"] = json!(name);
        data["sequence_number"] = json!(seq);
        seq += 1;
        sse_event(out, Some(name), &data);
    };
    let mut in_progress = response.clone();
    in_progress["status"] = json!("in_progress");
    in_progress["output"] = json!([]);
    emit(
        &mut out,
        "response.created",
        json!({ "response": in_progress }),
    );
    let mut added = item.clone();
    added["status"] = json!("in_progress");
    match &turn {
        ScriptedTurn::Text { text } => {
            added["content"] = json!([]);
            emit(
                &mut out,
                "response.output_item.added",
                json!({ "output_index": 0, "item": added }),
            );
            for piece in chunks(text, 8) {
                emit(
                    &mut out,
                    "response.output_text.delta",
                    json!({
                        "item_id": item["id"], "output_index": 0, "content_index": 0, "delta": piece,
                    }),
                );
            }
            emit(
                &mut out,
                "response.output_text.done",
                json!({
                    "item_id": item["id"], "output_index": 0, "content_index": 0, "text": text,
                }),
            );
        }
        ScriptedTurn::ToolUse { input, .. } => {
            added["arguments"] = json!("");
            emit(
                &mut out,
                "response.output_item.added",
                json!({ "output_index": 0, "item": added }),
            );
            let args = input.to_string();
            for piece in chunks(&args, 5) {
                emit(
                    &mut out,
                    "response.function_call_arguments.delta",
                    json!({
                        "item_id": item["id"], "output_index": 0, "delta": piece,
                    }),
                );
            }
            emit(
                &mut out,
                "response.function_call_arguments.done",
                json!({
                    "item_id": item["id"], "output_index": 0, "arguments": args,
                }),
            );
        }
    }
    emit(
        &mut out,
        "response.output_item.done",
        json!({ "output_index": 0, "item": item }),
    );
    emit(
        &mut out,
        "response.completed",
        json!({ "response": response }),
    );
    sse_response(out)
}

async fn openai_chat(State(state): State<AppState>, body: String) -> Response {
    let Ok(req) = serde_json::from_str::<Value>(&body) else {
        return bad_request("body is not JSON");
    };
    if req.get("messages").and_then(Value::as_array).is_none() {
        return bad_request("`messages` is required");
    }
    let model = req
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("mock-model")
        .to_string();
    let stream = req.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let (turn, n) = state.next("openai.chat_completions", &req);
    let id = format!("chatcmpl-mock-{n:06}");
    let usage = json!({ "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0 });
    let (message, finish) = match &turn {
        ScriptedTurn::Text { text } => (json!({ "role": "assistant", "content": text }), "stop"),
        ScriptedTurn::ToolUse { name, input } => (
            json!({ "role": "assistant", "content": null, "tool_calls": [{
                "id": format!("call_mock_{n:06}"), "type": "function",
                "function": { "name": name, "arguments": input.to_string() },
            }]}),
            "tool_calls",
        ),
    };
    if !stream {
        return json_response(&json!({
            "id": id, "object": "chat.completion", "created": 0, "model": model,
            "choices": [{ "index": 0, "message": message, "finish_reason": finish }],
            "usage": usage,
        }));
    }
    let chunk = |delta: Value, finish: Option<&str>| {
        json!({
            "id": id, "object": "chat.completion.chunk", "created": 0, "model": model,
            "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
        })
    };
    let mut out = String::new();
    sse_event(
        &mut out,
        None,
        &chunk(json!({ "role": "assistant", "content": "" }), None),
    );
    match &turn {
        ScriptedTurn::Text { text } => {
            for piece in chunks(text, 8) {
                sse_event(&mut out, None, &chunk(json!({ "content": piece }), None));
            }
        }
        ScriptedTurn::ToolUse { name, input } => {
            sse_event(
                &mut out,
                None,
                &chunk(
                    json!({ "tool_calls": [{
                        "index": 0, "id": format!("call_mock_{n:06}"), "type": "function",
                        "function": { "name": name, "arguments": "" },
                    }]}),
                    None,
                ),
            );
            for piece in chunks(&input.to_string(), 5) {
                sse_event(
                    &mut out,
                    None,
                    &chunk(
                        json!({ "tool_calls": [{
                            "index": 0, "function": { "arguments": piece },
                        }]}),
                        None,
                    ),
                );
            }
        }
    }
    sse_event(&mut out, None, &chunk(json!({}), Some(finish)));
    out.push_str("data: [DONE]\n\n");
    sse_response(out)
}

async fn models() -> Response {
    json_response(&json!({
        "object": "list",
        "data": [
            { "id": "mock-claude", "object": "model", "type": "model", "display_name": "MockModel (Anthropic)" },
            { "id": "mock-gpt", "object": "model", "owned_by": "agent-chat" },
        ],
    }))
}

async fn recorded(State(state): State<AppState>) -> Response {
    let requests = state
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .requests
        .clone();
    json_response(&serde_json::to_value(requests).unwrap_or(Value::Null))
}
