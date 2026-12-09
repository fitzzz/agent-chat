//! `agentchat acp-proxy -- <cmd>` tap: transparent line-level observer for editor <-> agent ACP
//! traffic (Zed, JetBrains, 40+ ACP agents). It never rewrites the human's traffic; it only
//! tracks sessions and turn state, and — when a session is idle — produces ONE doorbell
//! `session/prompt` line to inject toward the agent, whose response it then swallows.

use std::collections::BTreeMap;

use agent_client_protocol::v1::schema::{AGENT_METHOD_NAMES, ContentBlock, PromptRequest};
use agentchat_connector_api::SessionState;
use agentchat_policy::Doorbell;
use serde_json::{Value, json};

const PERMISSION_METHOD: &str = "session/request_permission";
const INJECT_PREFIX: &str = "agentchat-doorbell-";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TapState {
    prompting: bool,
    pending_permissions: u32,
}

/// Pure ACP traffic tap (no I/O); the proxy binary feeds it every line in both directions.
#[derive(Debug, Default)]
pub struct ProxyTap {
    sessions: BTreeMap<String, TapState>,
    new_requests: Vec<String>,
    prompt_requests: BTreeMap<String, String>,
    permission_requests: BTreeMap<String, String>,
    injected: BTreeMap<String, String>,
    counter: u64,
}

fn id_key(v: &Value) -> Option<String> {
    v.get("id").map(Value::to_string)
}

impl ProxyTap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Editor -> agent line.
    pub fn client_to_agent(&mut self, line: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let method = msg.get("method").and_then(Value::as_str);
        match (method, id_key(&msg)) {
            (Some(m), Some(id)) if m == AGENT_METHOD_NAMES.session_new => {
                self.new_requests.push(id)
            }
            (Some(m), Some(id)) if m == AGENT_METHOD_NAMES.session_prompt => {
                if let Some(sid) = msg.pointer("/params/sessionId").and_then(Value::as_str) {
                    self.sessions.entry(sid.to_string()).or_default().prompting = true;
                    self.prompt_requests.insert(id, sid.to_string());
                }
            }
            // The human answered a permission prompt in the editor.
            (None, Some(id)) => {
                if let Some(sid) = self.permission_requests.remove(&id)
                    && let Some(st) = self.sessions.get_mut(&sid)
                {
                    st.pending_permissions = st.pending_permissions.saturating_sub(1);
                }
            }
            _ => {}
        }
    }

    /// Agent -> editor line. Returns `false` when the proxy must NOT forward it (the response to
    /// an injected doorbell prompt, which the editor never asked for).
    pub fn agent_to_client(&mut self, line: &str) -> bool {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            return true;
        };
        let method = msg.get("method").and_then(Value::as_str);
        match (method, id_key(&msg)) {
            (Some(PERMISSION_METHOD), Some(id)) => {
                if let Some(sid) = msg.pointer("/params/sessionId").and_then(Value::as_str) {
                    self.sessions
                        .entry(sid.to_string())
                        .or_default()
                        .pending_permissions += 1;
                    self.permission_requests.insert(id, sid.to_string());
                }
                true
            }
            (None, Some(id)) => {
                if let Some(pos) = self.new_requests.iter().position(|r| r == &id) {
                    self.new_requests.remove(pos);
                    if let Some(sid) = msg.pointer("/result/sessionId").and_then(Value::as_str) {
                        self.sessions.entry(sid.to_string()).or_default();
                    }
                }
                if let Some(sid) = self.prompt_requests.remove(&id)
                    && let Some(st) = self.sessions.get_mut(&sid)
                {
                    st.prompting = false;
                }
                if let Some(sid) = self.injected.remove(&id) {
                    if let Some(st) = self.sessions.get_mut(&sid) {
                        st.prompting = false;
                    }
                    return false;
                }
                true
            }
            _ => true,
        }
    }

    #[must_use]
    pub fn sessions(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    #[must_use]
    pub fn state(&self, session: &str) -> Option<SessionState> {
        self.sessions.get(session).map(|st| {
            if st.pending_permissions > 0 {
                SessionState::Blocked
            } else if st.prompting {
                SessionState::Busy
            } else {
                SessionState::Idle
            }
        })
    }

    /// Builds the doorbell prompt line to inject toward the agent — only for an idle session.
    pub fn doorbell_line(&mut self, session: &str, doorbell: &Doorbell) -> Option<String> {
        if self.state(session) != Some(SessionState::Idle) {
            return None;
        }
        self.counter += 1;
        let id = format!("{INJECT_PREFIX}{}", self.counter);
        let req = PromptRequest::new(
            session.to_string(),
            vec![ContentBlock::from(doorbell.render())],
        );
        let line = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": AGENT_METHOD_NAMES.session_prompt,
            "params": serde_json::to_value(req).ok()?,
        })
        .to_string();
        self.injected
            .insert(Value::String(id).to_string(), session.to_string());
        if let Some(st) = self.sessions.get_mut(session) {
            st.prompting = true;
        }
        Some(line)
    }
}
