//! $0 MockModel wire tests: Anthropic SSE `tool_use` and OpenAI streaming (Responses + Chat).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test helpers outside #[test] fns"
)]

use agentchat_mock_model::{MockModelConfig, Scenario, ScriptedTurn, start_mock_server};
use serde_json::{Value, json};

#[allow(
    deprecated,
    reason = "ring is the workspace's only rustls provider; tests only speak plain loopback HTTP"
)]
fn client() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

/// Parses an SSE body into `(event_name, data_json)` pairs (`[DONE]` -> `Value::Null`).
fn parse_sse(body: &str) -> Vec<(Option<String>, Value)> {
    body.split("\n\n")
        .filter(|frame| !frame.trim().is_empty())
        .map(|frame| {
            let mut event = None;
            let mut data = String::new();
            for line in frame.lines() {
                if let Some(e) = line.strip_prefix("event: ") {
                    event = Some(e.to_string());
                } else if let Some(d) = line.strip_prefix("data: ") {
                    data.push_str(d);
                }
            }
            let value = if data == "[DONE]" {
                Value::Null
            } else {
                serde_json::from_str(&data).unwrap()
            };
            (event, value)
        })
        .collect()
}

fn tool_scenario() -> Scenario {
    Scenario {
        name: "tool".to_string(),
        turns: vec![
            ScriptedTurn::ToolUse {
                name: "agentchat_inbox".to_string(),
                input: json!({ "limit": 5, "thread": "billing-api" }),
            },
            ScriptedTurn::Text {
                text: "Replied to Lium about the webhook schema.".to_string(),
            },
        ],
        fallback: ScriptedTurn::Text {
            text: "fallback".to_string(),
        },
    }
}

#[tokio::test]
async fn anthropic_messages_sse_streams_tool_use_then_text_at_zero_cost() {
    let server = start_mock_server(MockModelConfig {
        bind_addr: String::new(),
        scenario: tool_scenario(),
        ..MockModelConfig::default()
    })
    .await
    .unwrap();
    let url = format!("{}/v1/messages", server.base_url());
    let resp = client()
        .post(&url)
        .header("x-api-key", "mock-not-a-secret")
        .header("anthropic-version", "2023-06-01")
        .json(&json!({
            "model": "claude-mock",
            "max_tokens": 256,
            "stream": true,
            "messages": [{ "role": "user", "content": "[agent-chat] reply ready" }],
            "tools": [{ "name": "agentchat_inbox", "input_schema": { "type": "object" } }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    assert_eq!(resp.headers()["x-mock-cost-usd"], "0.00");
    let events = parse_sse(&resp.text().await.unwrap());
    let names: Vec<&str> = events.iter().filter_map(|(e, _)| e.as_deref()).collect();
    assert_eq!(names.first(), Some(&"message_start"));
    assert_eq!(names.last(), Some(&"message_stop"));
    let start = events
        .iter()
        .find(|(e, _)| e.as_deref() == Some("content_block_start"))
        .unwrap();
    assert_eq!(start.1["content_block"]["type"], "tool_use");
    assert_eq!(start.1["content_block"]["name"], "agentchat_inbox");
    let partial: String = events
        .iter()
        .filter(|(_, d)| d["delta"]["type"] == "input_json_delta")
        .map(|(_, d)| d["delta"]["partial_json"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        serde_json::from_str::<Value>(&partial).unwrap(),
        json!({ "limit": 5, "thread": "billing-api" })
    );
    let delta = events
        .iter()
        .find(|(e, _)| e.as_deref() == Some("message_delta"))
        .unwrap();
    assert_eq!(delta.1["delta"]["stop_reason"], "tool_use");
    assert_eq!(events[0].1["message"]["usage"]["input_tokens"], 0);

    // Second turn: plain text, non-streaming JSON.
    let resp: Value = client()
        .post(&url)
        .json(&json!({ "model": "claude-mock", "max_tokens": 64, "messages": [] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        resp["content"][0]["text"],
        "Replied to Lium about the webhook schema."
    );
    assert_eq!(resp["stop_reason"], "end_turn");

    let recorded = server.requests();
    assert_eq!(recorded.len(), 2);
    assert!(recorded[0].stream);
    assert_eq!(recorded[0].api, "anthropic.messages");
    server.shutdown().await;
}

#[tokio::test]
async fn openai_responses_streaming_function_call() {
    let server = start_mock_server(MockModelConfig {
        bind_addr: String::new(),
        scenario: tool_scenario(),
        ..MockModelConfig::default()
    })
    .await
    .unwrap();
    let body = client()
        .post(format!("{}/v1/responses", server.base_url()))
        .json(&json!({ "model": "gpt-mock", "stream": true, "input": "[agent-chat] reply ready" }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let events = parse_sse(&body);
    let names: Vec<&str> = events.iter().filter_map(|(e, _)| e.as_deref()).collect();
    assert_eq!(names.first(), Some(&"response.created"));
    assert_eq!(names.last(), Some(&"response.completed"));
    assert!(names.contains(&"response.function_call_arguments.delta"));
    let args: String = events
        .iter()
        .filter(|(e, _)| e.as_deref() == Some("response.function_call_arguments.delta"))
        .map(|(_, d)| d["delta"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        serde_json::from_str::<Value>(&args).unwrap(),
        json!({ "limit": 5, "thread": "billing-api" })
    );
    let done = &events.last().unwrap().1;
    assert_eq!(done["response"]["output"][0]["type"], "function_call");
    assert_eq!(done["response"]["output"][0]["name"], "agentchat_inbox");
    let seqs: Vec<u64> = events
        .iter()
        .map(|(_, d)| d["sequence_number"].as_u64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1));

    // Next turn streams text deltas.
    let body = client()
        .post(format!("{}/v1/responses", server.base_url()))
        .json(&json!({ "model": "gpt-mock", "stream": true, "input": [] }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let text: String = parse_sse(&body)
        .iter()
        .filter(|(e, _)| e.as_deref() == Some("response.output_text.delta"))
        .map(|(_, d)| d["delta"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(text, "Replied to Lium about the webhook schema.");
    server.shutdown().await;
}

#[tokio::test]
async fn openai_chat_completions_streaming_tool_calls_and_done() {
    let server = start_mock_server(MockModelConfig {
        bind_addr: String::new(),
        scenario: tool_scenario(),
        ..MockModelConfig::default()
    })
    .await
    .unwrap();
    let body = client()
        .post(format!("{}/v1/chat/completions", server.base_url()))
        .json(&json!({
            "model": "gpt-mock",
            "stream": true,
            "messages": [{ "role": "user", "content": "hi" }],
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.trim_end().ends_with("data: [DONE]"));
    let chunks = parse_sse(&body);
    let args: String = chunks
        .iter()
        .filter_map(|(_, d)| d.pointer("/choices/0/delta/tool_calls/0/function/arguments"))
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        serde_json::from_str::<Value>(&args).unwrap(),
        json!({ "limit": 5, "thread": "billing-api" })
    );
    let finish = chunks
        .iter()
        .filter_map(|(_, d)| d.pointer("/choices/0/finish_reason"))
        .find_map(Value::as_str);
    assert_eq!(finish, Some("tool_calls"));

    // Non-streaming text completion.
    let resp: Value = client()
        .post(format!("{}/v1/chat/completions", server.base_url()))
        .json(&json!({ "model": "gpt-mock", "messages": [] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        resp["choices"][0]["message"]["content"],
        "Replied to Lium about the webhook schema."
    );
    assert_eq!(resp["usage"]["total_tokens"], 0);

    // Invalid requests are rejected like the real APIs.
    let bad = client()
        .post(format!("{}/v1/chat/completions", server.base_url()))
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    server.shutdown().await;
}

#[tokio::test]
async fn non_loopback_bind_is_refused() {
    let err = start_mock_server(MockModelConfig {
        bind_addr: "0.0.0.0:0".to_string(),
        scenario: Scenario::default(),
        ..MockModelConfig::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("loopback"));
}

#[tokio::test]
async fn inbox_then_reply_propagates_live_ticket_and_adapts_tool_names() {
    let server = start_mock_server(MockModelConfig {
        bind_addr: String::new(),
        scenario: Scenario::inbox_then_reply(),
        ..MockModelConfig::default()
    })
    .await
    .unwrap();
    let url = format!("{}/v1/messages", server.base_url());
    let tools = json!([
        { "name": "mcp__agentchat__inbox", "input_schema": { "type": "object" } },
        { "name": "mcp__agentchat__reply", "input_schema": { "type": "object" } },
    ]);
    // Turn 1: adapted inbox tool name.
    let r1: Value = client()
        .post(&url)
        .json(&json!({
            "model": "claude-mock",
            "messages": [{ "role": "user", "content": "check inbox" }],
            "tools": tools,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["content"][0]["name"], "mcp__agentchat__inbox");

    // Turn 2: tool result carries a real tk_... ticket; reply must echo that exact ticket.
    let live_ticket = "tk_01J9Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1";
    let r2: Value = client()
        .post(&url)
        .json(&json!({
            "model": "claude-mock",
            "messages": [
                { "role": "user", "content": format!("inbox returned ticket {live_ticket}") }
            ],
            "tools": tools,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["content"][0]["name"], "mcp__agentchat__reply");
    assert_eq!(r2["content"][0]["input"]["ticket"], live_ticket);
    assert!(r2["content"][0]["input"]["text"].is_string());

    // By default /__mock/requests is not exposed (CM-113).
    let rec = client()
        .get(format!("{}/__mock/requests", server.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(rec.status(), 404);

    // Loading a new scenario clears prior recorded requests.
    assert_eq!(server.requests().len(), 2);
    server.load(Scenario::default());
    assert!(server.requests().is_empty());

    server.shutdown().await;
}
