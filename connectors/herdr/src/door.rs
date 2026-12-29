//! Herdr `hc` OpenRPC door: NDJSON JSON-RPC 2.0 over the `hc` terminal socket via `LocalIpc`.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use agentchat_connector_api::ConnectorEnv;
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

const MAX_REPLY_BYTES: u64 = 4 * 1024 * 1024;

/// Failure of one door exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    /// `hc` answered with a JSON-RPC error.
    Rejected { code: i64, message: String },
    /// The request was written but no answer arrived (delivery uncertain).
    Timeout,
    /// Transport loss or malformed reply after sending the request (delivery uncertain).
    Uncertain(String),
    /// Nothing was sent (socket missing / refused).
    Unreachable(String),
    /// The answer was not JSON-RPC shaped.
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;

    async fn call_endpoint(
        &self,
        _endpoint: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        self.call(method, params).await
    }

    fn candidate_endpoints(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Production door: resolves the `hc` socket, writes one request line, reads until the matching
/// response. Server-initiated messages are ignored (never answered).
pub(crate) struct HcSocketDoor {
    env: ConnectorEnv,
    socket_env: String,
    socket_path: Option<String>,
    timeout_ms: u64,
    /// Per-PID-lifetime cache of `(pid, started_at_ms) -> Option<socket_path>` so process
    /// environments are inspected at most once per PID lifetime.
    env_cache: Mutex<HashMap<(u32, u64), Option<String>>>,
}

fn normalized_basename(raw: &str) -> String {
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    tail.trim().trim_end_matches(".exe").to_ascii_lowercase()
}

fn is_priority_herdr_proc(name: &str, exe: Option<&std::path::Path>, cmdline: &[String]) -> bool {
    let matches_priority_name = |token: &str| {
        matches!(
            token,
            "agentchat-mcp"
                | "agy"
                | "antigravity"
                | "claude"
                | "claude-code"
                | "codex"
                | "codex-aarch64-apple-darwin"
                | "codex-x86_64-apple-darwin"
                | "hc"
                | "herdr"
                | "herdr-core"
                | "herdr-app"
                | "herdrd"
                | "opencode"
                | "gemini"
        )
    };
    if matches_priority_name(&normalized_basename(name)) {
        return true;
    }
    if let Some(exe_path) = exe {
        let norm_exe = exe_path
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        if norm_exe.contains("/claude/versions/") {
            return true;
        }
        if exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches_priority_name(&normalized_basename(n)))
        {
            return true;
        }
    }
    cmdline
        .first()
        .is_some_and(|argv0| matches_priority_name(&normalized_basename(argv0)))
}

fn default_herdr_socket_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Some(state_home) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        let p = std::path::PathBuf::from(state_home)
            .join("herdr-core")
            .join("default")
            .join("default.sock");
        out.push(p.to_string_lossy().into_owned());
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let p = std::path::PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("herdr-core")
            .join("default")
            .join("default.sock");
        let s = p.to_string_lossy().into_owned();
        if !out.iter().any(|existing| existing == &s) {
            out.push(s);
        }
    }
    out
}

impl HcSocketDoor {
    pub(crate) fn new(
        env: ConnectorEnv,
        socket_env: String,
        socket_path: Option<String>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            env,
            socket_env,
            socket_path,
            timeout_ms,
            env_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Collects all distinct `hc` control sockets across own env and live processes in
    /// deterministic order (explicit `params.socket_path` first if configured, then own env, then
    /// high-probability non-SIP Herdr/agent processes before remaining processes).
    fn endpoints(&self) -> Vec<String> {
        if let Some(p) = &self.socket_path {
            return vec![p.clone()];
        }
        let mut out = Vec::new();
        if let Ok(sock) = std::env::var(&self.socket_env)
            && !sock.is_empty()
        {
            out.push(sock);
        }
        let wanted = [self.socket_env.as_str()];
        let procs = self.env.processes.list_processes();
        let live_keys: HashSet<(u32, u64)> =
            procs.iter().map(|p| (p.pid.0, p.started_at_ms)).collect();
        let (mut prioritized, rest): (Vec<_>, Vec<_>) = procs
            .into_iter()
            .partition(|p| is_priority_herdr_proc(&p.name, p.exe.as_deref(), &p.cmdline));
        prioritized.extend(rest);
        let mut cache = self.env_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|k, _| live_keys.contains(k));
        for p in &prioritized {
            let key = (p.pid.0, p.started_at_ms);
            let value = cache
                .entry(key)
                .or_insert_with(|| {
                    self.env
                        .processes
                        .env_vars(p.pid, &wanted)
                        .into_iter()
                        .find_map(|(k, v)| {
                            (k == self.socket_env && !v.is_empty()).then(|| v.as_str().to_string())
                        })
                })
                .clone();
            if let Some(sock) = value
                && !out.iter().any(|e| e == &sock)
            {
                out.push(sock);
            }
        }
        if self.socket_env == "HC_TERMINAL_SOCKET" {
            for candidate in default_herdr_socket_candidates() {
                if std::path::Path::new(&candidate).exists() && !out.iter().any(|e| e == &candidate)
                {
                    out.push(candidate);
                }
            }
        }
        out
    }

    fn endpoint(&self) -> Option<String> {
        self.endpoints().into_iter().next()
    }
}

impl core::fmt::Debug for HcSocketDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HcSocketDoor")
            .field("socket_env", &self.socket_env)
            .finish()
    }
}

#[async_trait]
impl Door for HcSocketDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let endpoint = self.endpoint().ok_or_else(|| {
            DoorError::Unreachable(format!("no `{}` socket found", self.socket_env))
        })?;
        self.call_endpoint(&endpoint, method, params).await
    }

    async fn call_endpoint(
        &self,
        endpoint: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        // `terminal.send` may legitimately block for the draft wait; give it room.
        let extra = params.get("timeout").and_then(Value::as_u64).unwrap_or(0) * 1_000;
        let timeout = Duration::from_millis(self.timeout_ms.saturating_add(extra));
        ndjson_call(&self.env, endpoint, method, params, timeout).await
    }

    fn candidate_endpoints(&self) -> Vec<String> {
        self.endpoints()
    }
}

/// One NDJSON JSON-RPC exchange over `env.ipc` (connection per call), bounded by one end-to-end
/// deadline covering connect, write, flush, and bounded reply reading.
pub(crate) async fn ndjson_call(
    env: &ConnectorEnv,
    endpoint: &str,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, DoorError> {
    let mut request_sent = false;
    let exchange = async {
        let stream = env
            .ipc
            .connect(endpoint)
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        let (read, mut write) = tokio::io::split(stream);
        let mut line =
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        line.push('\n');
        request_sent = true;
        write
            .write_all(line.as_bytes())
            .await
            .map_err(|e| DoorError::Uncertain(e.to_string()))?;
        write
            .flush()
            .await
            .map_err(|e| DoorError::Uncertain(e.to_string()))?;
        let mut reader = BufReader::new(read);
        loop {
            let mut buf = Vec::new();
            let n = (&mut reader)
                .take(MAX_REPLY_BYTES + 1)
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| DoorError::Uncertain(e.to_string()))?;
            if n == 0 {
                return Err(DoorError::Uncertain(
                    "hc closed the connection before reply".to_string(),
                ));
            }
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_REPLY_BYTES {
                return Err(DoorError::Drift("hc reply exceeded size limit".to_string()));
            }
            let text = std::str::from_utf8(&buf)
                .map_err(|_| DoorError::Drift("non-UTF-8 line from hc".to_string()))?;
            let msg: Value = serde_json::from_str(text.trim())
                .map_err(|e| DoorError::Drift(format!("non-JSON line from hc: {e}")))?;
            if msg.get("method").is_some() || msg.get("id").and_then(Value::as_u64) != Some(1) {
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(DoorError::Rejected {
                    code: err.get("code").and_then(Value::as_i64).unwrap_or(-32_000),
                    message: err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
            return msg
                .get("result")
                .cloned()
                .ok_or_else(|| DoorError::Drift("JSON-RPC response without result".to_string()));
        }
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(res) => res,
        Err(_) if request_sent => Err(DoorError::Timeout),
        Err(_) => Err(DoorError::Unreachable(format!(
            "hc connect timed out after {} ms",
            timeout.as_millis()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use agentchat_testkit::FakeSpawner;

    use super::*;

    #[test]
    fn socket_env_cache_caches_per_pid_lifetime_prunes_dead_and_refreshes_on_reuse() {
        let (env, procs) = crate::harness::env(
            &json!({
                "processes": [
                    {
                        "pid": 100,
                        "parent": 1,
                        "started_at_ms": 5000,
                        "name": "hc",
                        "cmdline": ["hc"],
                        "env": {"HC_SOCKET": "/tmp/hc-1.sock"}
                    },
                    {
                        "pid": 200,
                        "parent": 1,
                        "started_at_ms": 6000,
                        "name": "bash",
                        "cmdline": ["bash"],
                        "env": {}
                    }
                ]
            }),
            Arc::new(FakeSpawner::default()),
        );
        let door = HcSocketDoor::new(env, "HC_SOCKET".to_string(), None, 1_000);
        assert_eq!(door.endpoints(), vec!["/tmp/hc-1.sock"]);
        assert_eq!(door.env_cache.lock().unwrap().len(), 2);

        // Clearing the fake inspector's env table while keeping (100, 5000) alive proves
        // repeated discovery passes read strictly from the cache without calling env_vars().
        procs.envs.lock().unwrap().clear();
        assert_eq!(door.endpoints(), vec!["/tmp/hc-1.sock"]);
        assert_eq!(door.env_cache.lock().unwrap().len(), 2);

        // Removing dead PID 200 prunes its cache entry on the next pass.
        let pid_200 = procs
            .processes
            .lock()
            .unwrap()
            .keys()
            .copied()
            .find(|p| p.0 == 200)
            .unwrap();
        procs.remove(pid_200);
        assert_eq!(door.endpoints(), vec!["/tmp/hc-1.sock"]);
        assert_eq!(door.env_cache.lock().unwrap().len(), 1);
        assert!(door.env_cache.lock().unwrap().contains_key(&(100, 5000)));

        // PID reuse (same PID 100, newer started_at_ms) misses the cache and re-reads env_vars.
        let pid_100 = procs
            .processes
            .lock()
            .unwrap()
            .keys()
            .copied()
            .find(|p| p.0 == 100)
            .unwrap();
        {
            let mut pmap = procs.processes.lock().unwrap();
            pmap.get_mut(&pid_100).unwrap().started_at_ms = 9999;
        }
        procs.envs.lock().unwrap().insert(
            pid_100,
            std::collections::BTreeMap::from([(
                "HC_SOCKET".to_string(),
                "/tmp/hc-reused.sock".to_string(),
            )]),
        );
        assert_eq!(door.endpoints(), vec!["/tmp/hc-reused.sock"]);
        assert_eq!(door.env_cache.lock().unwrap().len(), 1);
        assert!(door.env_cache.lock().unwrap().contains_key(&(100, 9999)));
    }

    #[test]
    fn endpoints_prioritize_non_sip_agent_processes_and_survive_empty_zsh_env() {
        let (env, procs) = crate::harness::env(
            &json!({
                "processes": [
                    {
                        "pid": 10,
                        "parent": 1,
                        "started_at_ms": 1000,
                        "name": "zsh",
                        "cmdline": ["/bin/zsh"],
                        "env": {}
                    },
                    {
                        "pid": 20,
                        "parent": 10,
                        "started_at_ms": 2000,
                        "name": "vim",
                        "cmdline": ["vim"],
                        "env": {"HC_TEST_SOCK_MACOS": "/tmp/hc-low-priority.sock"}
                    },
                    {
                        "pid": 30,
                        "parent": 10,
                        "started_at_ms": 3000,
                        "name": "2.1.341",
                        "cmdline": [],
                        "env": {"HC_TEST_SOCK_MACOS": "/tmp/hc-claude-versioned.sock"}
                    },
                    {
                        "pid": 40,
                        "parent": 30,
                        "started_at_ms": 4000,
                        "name": "agentchat-mcp",
                        "cmdline": ["agentchat-mcp"],
                        "env": {"HC_TEST_SOCK_MACOS": "/tmp/hc-mcp.sock"}
                    }
                ]
            }),
            Arc::new(FakeSpawner::default()),
        );
        // Set symlink-versioned Claude `exe` path (as sysinfo reports on macOS).
        {
            let mut pmap = procs.processes.lock().unwrap();
            let pid_30 = pmap.keys().copied().find(|p| p.0 == 30).unwrap();
            pmap.get_mut(&pid_30).unwrap().exe = Some(std::path::PathBuf::from(
                "/Users/andres/.local/share/claude/versions/2.1.341",
            ));
        }

        let door = HcSocketDoor::new(env, "HC_TEST_SOCK_MACOS".to_string(), None, 1_000);
        // Non-SIP agent processes (`claude` versioned binary & `agentchat-mcp`) are prioritized
        // ahead of unrelated shell/editor processes (`zsh` returning empty env under SIP, `vim`).
        assert_eq!(
            door.endpoints(),
            vec![
                "/tmp/hc-claude-versioned.sock",
                "/tmp/hc-mcp.sock",
                "/tmp/hc-low-priority.sock",
            ]
        );
    }
}
