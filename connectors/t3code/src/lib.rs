#![forbid(unsafe_code)]

//! WP-4 T3 Code host connector (fixture-first; wake rung ships as `preview` until spike `S-5`).
//!
//! Wakes use `orchestration.dispatchCommand` with `type: "message.dispatch"` and a hot-patchable
//! `params.dispatch_mode` (defaulting to `"queue_after_active"` while `preview = true` until a
//! live T3 Code install confirms its exact non-interrupting steer `dispatchMode.type` token in
//! spike `S-5`). T3 Code is the single writer over the Codex child it owns (the host suppresses
//! child rungs), and sessions report their worktree as `repo_root`.

mod door;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, NativeSessionId, ProbeReport, ProcessRef, RingMode,
    RingOptions, RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{Door, DoorError, WsDoor, WsUrl};

pub const CONNECTOR_ID: &str = "t3code";
pub const RUNG_ID: &str = "t3code-ws";
const MANIFEST_TOML: &str = include_str!("../connector.toml");

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 5] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::QueueBehindTurn,
    Capability::ReadContext,
];

/// Maps a T3 thread session status.
#[must_use]
pub fn map_status(raw: Option<&str>) -> SessionState {
    match raw {
        Some("idle" | "ready" | "stopped") => SessionState::Idle,
        Some("running" | "starting") => SessionState::Busy,
        Some("awaiting_approval") => SessionState::Blocked,
        Some("awaiting_input") => SessionState::HumanDrafting,
        _ => SessionState::Unknown,
    }
}

pub struct T3CodeConnector {
    manifest: ConnectorManifest,
    door: Arc<dyn Door>,
    env: Option<ConnectorEnv>,
}

impl core::fmt::Debug for T3CodeConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("T3CodeConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("t3 code rejected ({code}): {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Uncertain(m) | DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

impl T3CodeConnector {
    #[cfg(test)]
    fn with_door(manifest: ConnectorManifest, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            door,
            env: None,
        }
    }

    fn with_door_and_env(
        manifest: ConnectorManifest,
        door: Arc<dyn Door>,
        env: ConnectorEnv,
    ) -> Self {
        Self {
            manifest,
            door,
            env: Some(env),
        }
    }

    fn host_daemon_process(&self) -> Option<ProcessRef> {
        let env = self.env.as_ref()?;
        let matches: Vec<ProcessRef> = env
            .processes
            .list_processes()
            .into_iter()
            .filter(|p| {
                let name = p.name.trim().trim_end_matches(".exe").to_ascii_lowercase();
                matches!(name.as_str(), "t3code" | "t3-code")
            })
            .map(|p| ProcessRef {
                pid: p.pid,
                started_at_ms: p.started_at_ms,
            })
            .collect();
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    }

    fn require_rung(&self) -> Result<(), ConnectorError> {
        if self.manifest.rungs.iter().any(|r| r.id == RUNG_ID) {
            Ok(())
        } else {
            Err(ConnectorError::Unavailable(format!(
                "rung `{RUNG_ID}` disabled"
            )))
        }
    }

    async fn threads(&self) -> Result<Vec<Value>, ConnectorError> {
        let snap = self
            .door
            .call("orchestration.getSnapshot", json!({}))
            .await
            .map_err(map_err)?;
        snap.get("threads")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| ConnectorError::Drift("snapshot lacks `threads`".to_string()))
    }

    fn thread_state(thread: &Value) -> SessionState {
        map_status(thread.pointer("/session/status").and_then(Value::as_str))
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        let state = Connector::state(self, session).await?;
        match state {
            SessionState::Blocked | SessionState::HumanDrafting | SessionState::Unknown => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Idle | SessionState::Busy => {}
        }
        let command_id = format!("agentchat-{}", doorbell.ticket.as_str());
        let dispatch_mode = self
            .manifest
            .params
            .get("dispatch_mode")
            .and_then(Value::as_str)
            .unwrap_or("queue_after_active");
        let params = json!({
            "command": {
                "type": "message.dispatch",
                "commandId": command_id,
                "threadId": session.0,
                "message": { "role": "user", "text": doorbell.render() },
                "dispatchMode": { "type": dispatch_mode },
            }
        });
        match self
            .door
            .call("orchestration.dispatchCommand", params)
            .await
        {
            Ok(_) if state == SessionState::Busy && dispatch_mode == "queue_after_active" => {
                Ok(DeliveryOutcome::Queued)
            }
            Ok(v) => Ok(DeliveryOutcome::Delivered {
                native_turn: v.get("sequence").and_then(|s| {
                    s.as_str()
                        .map(str::to_string)
                        .or_else(|| s.as_u64().map(|n| n.to_string()))
                }),
            }),
            Err(DoorError::Timeout | DoorError::Uncertain(_) | DoorError::Drift(_)) => {
                Ok(DeliveryOutcome::Uncertain)
            }
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "t3 code has no non-waking note door".to_string(),
        ))
    }
}

#[async_trait]
impl Connector for T3CodeConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let res = self.threads().await;
        let available = res.is_ok();
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available,
                    detail: Some(match &res {
                        Ok(_) if r.preview => {
                            "preview rung until spike S-5 confirms pairing/method names".to_string()
                        }
                        Ok(_) => "ok".to_string(),
                        Err(e) => e.to_string(),
                    }),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        self.require_rung()?;
        let mut out = Vec::new();
        let fallback_host_proc = self.host_daemon_process();
        for t in self.threads().await? {
            let id = t
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ConnectorError::Drift("thread without `id`".to_string()))?;
            let worktree = t
                .get("worktreePath")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let explicit_proc = self.env.as_ref().and_then(|env| {
                let raw_pid = t
                    .get("pid")
                    .or_else(|| t.get("foregroundPid"))
                    .and_then(Value::as_u64)?;
                let pid = serde_json::from_value(json!(raw_pid)).ok()?;
                let info = env.processes.info(pid)?;
                Some(ProcessRef {
                    pid: info.pid,
                    started_at_ms: info.started_at_ms,
                })
            });
            let (process, used_shared_daemon) = match explicit_proc {
                Some(p) => (Some(p), false),
                None => (fallback_host_proc, fallback_host_proc.is_some()),
            };
            let mut metadata = Map::new();
            metadata.insert("single_writer".to_string(), json!(true));
            if used_shared_daemon {
                metadata.insert("shared_daemon_pid".to_string(), json!(true));
            }
            if let Some(fg) = t.get("foregroundPid").and_then(Value::as_u64) {
                metadata.insert("foreground_pid".to_string(), json!(fg));
            }
            if let Some(p) = t.get("projectId").and_then(Value::as_str) {
                metadata.insert("project_id".to_string(), json!(p));
            }
            out.push(DetectedSession {
                native_id: NativeSessionId(id.to_string()),
                title: t
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(id)
                    .to_string(),
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Host,
                state: Self::thread_state(&t),
                process,
                cwd: worktree.clone(),
                repo_root: worktree,
                harness_version: None,
                metadata,
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        self.threads()
            .await?
            .iter()
            .find(|t| t.get("id").and_then(Value::as_str) == Some(session.0.as_str()))
            .map(Self::thread_state)
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.ring_doorbell(session, doorbell.get(), options).await
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.note_plain(session, note.get()).await
    }

    async fn context(
        &self,
        session: &NativeSessionId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        self.require_rung()?;
        let threads = self.threads().await?;
        let thread = threads
            .iter()
            .find(|t| t.get("id").and_then(Value::as_str) == Some(session.0.as_str()))
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))?;
        let text: Vec<&str> = thread
            .get("messages")
            .and_then(Value::as_array)
            .map(|m| {
                m.iter()
                    .filter_map(|x| x.get("text").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        let joined = text.join("\n");
        let mut start = joined.len().saturating_sub(max_bytes);
        while !joined.is_char_boundary(start) {
            start += 1;
        }
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("t3code:{}", session.0),
                content: joined[start..].to_string(),
            }],
            truncated: start > 0,
            ..SessionContext::default()
        })
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: CONNECTOR_ID.to_string(),
            already_configured: true,
            steps: Vec::new(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "T3 Code".to_string(),
        version: semver::Version::new(0, 1, 0),
        role: ConnectorRole::Host,
        detect: Vec::new(),
        max_capabilities: CEILING.into_iter().collect(),
        rungs: Vec::new(),
        runtime: agentchat_connector_api::Runtime::Builtin,
        params: Map::new(),
        used_surface: agentchat_connector_api::UsedSurface::default(),
    }
}

fn validate(manifest: &ConnectorManifest) -> Result<(), ConnectorError> {
    if manifest.id != CONNECTOR_ID {
        return Err(ConnectorError::InvalidManifest(format!(
            "manifest id `{}`",
            manifest.id
        )));
    }
    let ceiling: BTreeSet<Capability> = CEILING.into_iter().collect();
    if !manifest.max_capabilities.is_subset(&ceiling) {
        return Err(ConnectorError::CeilingExceeded(
            "t3code manifest exceeds ceiling".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct Factory;

impl ConnectorFactory for Factory {
    fn default_manifest(&self) -> ConnectorManifest {
        bundled_manifest().unwrap_or_else(|_| fallback_manifest())
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        validate(&manifest)?;
        let url = manifest
            .params
            .get("ws_url")
            .and_then(Value::as_str)
            .unwrap_or("ws://127.0.0.1:3773/ws");
        let url =
            WsUrl::parse(url).map_err(|e| ConnectorError::InvalidManifest(format!("{e:?}")))?;
        // Local pairing token written by the setup flow (never peer-supplied, never logged).
        let bearer = std::fs::read_to_string(env.state_dir.join("t3code").join("token"))
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty() && !t.chars().any(char::is_control));
        let door = WsDoor {
            url,
            bearer,
            timeout_ms: manifest
                .params
                .get("rpc_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000),
        };
        Ok(Arc::new(T3CodeConnector::with_door_and_env(
            manifest,
            Arc::new(door),
            env,
        )))
    }
}

/// Frozen WP-0 factory entry point.
#[must_use]
pub fn factory() -> Box<dyn ConnectorFactory> {
    Box::new(Factory)
}

#[cfg(test)]
#[path = "../../conformance/harness.rs"]
#[macro_use]
mod harness;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(T3CodeConnector);

    fn build(
        replay: Replay,
        _scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        Box::new(T3CodeConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay, "ws")),
        ))
    }

    #[tokio::test]
    async fn tier1_replay_conformance() {
        assert!(run_all(env!("CARGO_MANIFEST_DIR"), build).await >= 8);
    }

    #[tokio::test]
    async fn doorbell_only() {
        let bell = hostile_doorbell();
        let (out, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "idle_wake_doorbell_only",
            &bell,
            build,
        )
        .await;
        assert_eq!(out["outcome"], "delivered");
        assert_doorbell_only(&observed, &bell);
    }

    #[tokio::test]
    async fn queue_after_active_single_writer() {
        for stem in ["idle_wake_doorbell_only", "busy_queue_no_interrupt"] {
            let (_, observed) = run_one(env!("CARGO_MANIFEST_DIR"), stem, &doorbell(), build).await;
            let dispatch = observed
                .iter()
                .find(|c| c.method == "orchestration.dispatchCommand")
                .unwrap();
            assert_eq!(dispatch.params["command"]["type"], "message.dispatch");
            assert_eq!(
                dispatch.params["command"]["dispatchMode"]["type"],
                "queue_after_active"
            );
        }
        let (out, _) = run_one(env!("CARGO_MANIFEST_DIR"), "discover", &doorbell(), build).await;
        assert_eq!(out["sessions"][0]["metadata"]["single_writer"], true);
        assert_eq!(out["sessions"][0]["repo_root"], "/work/billing-wt");
        let m = bundled_manifest().unwrap();
        assert!(
            m.rungs.iter().all(|r| r.preview),
            "fixture-first wake rung stays preview"
        );
        assert_eq!(m.params["single_writer"], true);
        validate(&m).unwrap();
    }

    #[tokio::test]
    async fn hot_patched_steer_dispatch_mode_delivers_on_busy() {
        let mut m = bundled_manifest().unwrap();
        m.params.insert("dispatch_mode".to_string(), json!("steer"));
        let bell = doorbell();
        let script = format!(
            r#"{{"scenario":"x","op":"ring","expect":{{}}}}
{{"door":"ws","method":"orchestration.getSnapshot","params":{{}},"result":{{"threads":[{{"id":"thr-1","title":"billing","session":{{"status":"running"}}}}]}}}}
{{"door":"ws","method":"orchestration.dispatchCommand","params":{{"command":{{"type":"message.dispatch","threadId":"thr-1","message":{{"role":"user","text":"{}"}},"dispatchMode":{{"type":"steer"}}}}}},"result":{{"sequence":44}}}}"#,
            bell.render()
        );
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(&script).unwrap());
        let c = T3CodeConnector::with_door(m, Arc::new(ReplayDoor::new(replay, "ws")));
        let out = c
            .ring_doorbell(
                &NativeSessionId("thr-1".into()),
                &bell,
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Delivered {
                native_turn: Some("44".to_string())
            }
        );
    }

    #[tokio::test]
    async fn ring_maps_post_send_ws_timeout_to_uncertain() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // Connection 1: getSnapshot -> idle thread th-1.
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s1.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let req1 = String::from_utf8(head.clone()).unwrap();
            let k1 = req1
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept1 = crate::door::ws_accept_for(k1);
            s1.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept1}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s1.read(&mut req_buf).await.unwrap();
            let snap = json!({
                "id": 1,
                "result": {
                    "threads": [{"id": "th-1", "title": "t", "session": {"status": "idle"}}]
                }
            })
            .to_string()
            .into_bytes();
            let mut frame = vec![0x81, u8::try_from(snap.len()).unwrap()];
            frame.extend(snap);
            s1.write_all(&frame).await.unwrap();

            // Connection 2: dispatchCommand -> accept upgrade, receive frame, then hang.
            let (mut s2, _) = listener.accept().await.unwrap();
            head.clear();
            while !head.ends_with(b"\r\n\r\n") {
                s2.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let req2 = String::from_utf8(head).unwrap();
            let k2 = req2
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept2 = crate::door::ws_accept_for(k2);
            s2.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept2}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let _ = s2.read(&mut req_buf).await;
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        });

        let door = WsDoor {
            url: WsUrl::parse(&format!("ws://127.0.0.1:{port}/ws")).unwrap(),
            bearer: None,
            timeout_ms: 100,
        };
        let connector = T3CodeConnector::with_door(bundled_manifest().unwrap(), Arc::new(door));
        let outcome = connector
            .ring_doorbell(
                &NativeSessionId("th-1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Uncertain);
        server.abort();
    }

    #[tokio::test]
    async fn unknown_state_is_refused_and_post_send_close_maps_to_uncertain() {
        let script = r#"{"scenario":"unknown","op":"ring","expect":{}}
{"door":"ws","method":"orchestration.getSnapshot","params":{},"result":{"threads":[{"id":"th-unk","title":"t","session":{"status":"mystery"}}]}}"#;
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(script).unwrap());
        let c = T3CodeConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay.clone(), "ws")),
        );
        let out = c
            .ring_doorbell(
                &NativeSessionId("th-unk".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Refused {
                state: SessionState::Unknown
            }
        );
        assert!(
            replay
                .observed()
                .iter()
                .all(|o| o.method != "orchestration.dispatchCommand")
        );

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // Connection 1: getSnapshot -> idle.
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s1.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let req1 = String::from_utf8(head.clone()).unwrap();
            let k1 = req1
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept1 = crate::door::ws_accept_for(k1);
            s1.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept1}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s1.read(&mut req_buf).await.unwrap();
            let snap = json!({
                "id": 1,
                "result": {
                    "threads": [{"id": "th-1", "title": "t", "session": {"status": "idle"}}]
                }
            })
            .to_string()
            .into_bytes();
            let mut frame = vec![0x81, u8::try_from(snap.len()).unwrap()];
            frame.extend(snap);
            s1.write_all(&frame).await.unwrap();

            // Connection 2: dispatchCommand -> accept upgrade, read frame, immediately close socket.
            let (mut s2, _) = listener.accept().await.unwrap();
            head.clear();
            while !head.ends_with(b"\r\n\r\n") {
                s2.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let req2 = String::from_utf8(head).unwrap();
            let k2 = req2
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept2 = crate::door::ws_accept_for(k2);
            s2.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept2}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let _ = s2.read(&mut req_buf).await;
            drop(s2);
        });

        let door = WsDoor {
            url: WsUrl::parse(&format!("ws://127.0.0.1:{port}/ws")).unwrap(),
            bearer: None,
            timeout_ms: 1_000,
        };
        let connector = T3CodeConnector::with_door(bundled_manifest().unwrap(), Arc::new(door));
        let outcome = connector
            .ring_doorbell(
                &NativeSessionId("th-1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Uncertain);
        server.await.unwrap();
    }
}
