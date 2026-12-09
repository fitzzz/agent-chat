//! `SessionGraph`: OS-agnostic process-tree ancestry deduplication (PLAN §7.2).
//!
//! Uses ONLY `platform-api::ProcessInspector`. Every process is anchored as
//! `ProcessRef { pid, started_at_ms }` so recycled PIDs never collide with old sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use agentchat_connector_api::{ConnectorRole, DetectedSession, NativeSessionId, ProcessRef};
use agentchat_platform_api::{Pid, ProcessInspector};
use agentchat_ports::{EndpointId, EndpointSummary};

use crate::markers::{HostMarker, host_marker, read_markers};

/// Metadata key a host connector sets to the pid of the program in its foreground.
pub const META_FOREGROUND_PID: &str = "foreground_pid";
/// Metadata key an agent connector sets to the pid of an active daemon-spawned per-turn wake
/// process (e.g. an ACP `session/resume` turn) so its child MCP shim binds to the same endpoint.
pub const META_WAKE_PID: &str = "wake_pid";
/// Metadata key an agent connector may set to a specific human-readable agent name (e.g.
/// `"Antigravity"` instead of generic `"ACP Agents"`).
pub const META_AGENT_DISPLAY: &str = "agent_display";
/// Metadata key an agent connector sets when its own wake door is suppressed
/// (for example Codex `--no-daemon`, or a platform without a Codex control socket).
pub const META_WAKE_SUPPRESSED: &str = "wake_suppressed";

/// One session reported by one connector, plus the static facts the graph needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub connector_id: String,
    pub connector_name: String,
    pub role: ConnectorRole,
    /// Host owns ALL writes to nested agents (Paseo, T3 Code).
    pub single_writer: bool,
    /// Effective manifest grants `WakeIdle` (after compat-feed step-down).
    pub can_wake: bool,
    pub session: DetectedSession,
}

/// A connector-scoped session reference inside an endpoint.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    pub connector_id: String,
    pub native_id: NativeSessionId,
}

/// A deduplicated live local agent session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphEndpoint {
    pub id: EndpointId,
    pub title: String,
    pub runs_in: String,
    pub host: Option<Member>,
    pub agent: Option<Member>,
    pub agent_process: Option<ProcessRef>,
    pub host_process: Option<ProcessRef>,
    /// Host whose state (`blocked` / human draft) is checked BEFORE any rung rings.
    pub guard: Option<Member>,
    /// Ordered ring ladder (connector-level steps; MCP pull is the implicit final floor).
    pub ladder: Vec<Member>,
    /// Ordered quiet-note / context order (single-writer restricts it to the host).
    pub note_order: Vec<Member>,
    pub context_order: Vec<Member>,
    pub wakes_by_itself: bool,
    pub cwd: Option<PathBuf>,
    pub repo_root: Option<PathBuf>,
    /// Human-readable suppression notes (for `doctor` / diagnostics).
    pub suppressed: Vec<String>,
}

impl GraphEndpoint {
    #[must_use]
    pub fn summary(&self) -> EndpointSummary {
        let connector_id = self
            .agent
            .as_ref()
            .or(self.host.as_ref())
            .map(|m| m.connector_id.clone())
            .unwrap_or_default();
        EndpointSummary {
            id: self.id.clone(),
            title: self.title.clone(),
            runs_in: self.runs_in.clone(),
            connector_id,
            wakes_by_itself: self.wakes_by_itself,
            cwd: self.cwd.clone(),
            repo_root: self.repo_root.clone(),
        }
    }
}

/// The merged view of every live session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionGraph {
    endpoints: BTreeMap<EndpointId, GraphEndpoint>,
    /// Live host-reported foreground process anchor per endpoint (confirmed at graph build time).
    host_foreground: BTreeMap<EndpointId, ProcessRef>,
    /// Live agent-reported per-turn wake child anchor per endpoint (confirmed at graph build time).
    agent_wake: BTreeMap<EndpointId, ProcessRef>,
    /// Sessions dropped because their PID was recycled or the process is gone.
    stale: Vec<Member>,
}

const ENDPOINT_ID_DOMAIN: &[u8] = b"agentchat/v1/endpoint-id";

/// Deterministic, collision-resistant, human-safe endpoint id
/// (`ep_<connector>_<native>_<hash>`), never a raw UUID.
#[must_use]
pub fn endpoint_id(connector_id: &str, native: &str) -> EndpointId {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect()
    };
    let mut preimage =
        Vec::with_capacity(ENDPOINT_ID_DOMAIN.len() + 16 + connector_id.len() + native.len());
    preimage.extend_from_slice(ENDPOINT_ID_DOMAIN);
    preimage.extend_from_slice(
        &u64::try_from(connector_id.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    preimage.extend_from_slice(connector_id.as_bytes());
    preimage.extend_from_slice(
        &u64::try_from(native.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    preimage.extend_from_slice(native.as_bytes());
    let digest = agentchat_crypto::audit_chain_next(&[0u8; 32], &preimage);
    let mut short_hash = String::with_capacity(16);
    for byte in &digest[..8] {
        use core::fmt::Write as _;
        let _ = write!(&mut short_hash, "{byte:02x}");
    }
    EndpointId(format!(
        "ep_{}_{}_{short_hash}",
        clean(connector_id),
        clean(native)
    ))
}

fn process_is_live(inspector: &dyn ProcessInspector, process: ProcessRef) -> bool {
    inspector
        .info(process.pid)
        .is_some_and(|info| info.started_at_ms == process.started_at_ms)
}

fn meta_u64(session: &DetectedSession, key: &str) -> Option<u64> {
    session
        .metadata
        .get(key)
        .and_then(serde_json::Value::as_u64)
}

fn meta_bool(session: &DetectedSession, key: &str) -> bool {
    session
        .metadata
        .get(key)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

struct HostMatch {
    index: usize,
    /// Lower is closer (0 = verified env marker or foreground pid).
    distance: usize,
}

fn match_host(
    agent: &Candidate,
    hosts: &[&Candidate],
    inspector: &dyn ProcessInspector,
) -> Option<HostMatch> {
    let process = agent.session.process?;
    // 1. Verified env markers of the kernel-identified agent process (Herdr precedence rule).
    let markers = read_markers(inspector, process.pid);
    if let Some(marker) = host_marker(&markers) {
        let found = hosts.iter().position(|h| {
            h.connector_id == marker.connector_id()
                && match &marker {
                    HostMarker::HerdrLegacyPane(pane) => {
                        h.session.native_id.0 == *pane
                            || h.session
                                .metadata
                                .get("pane_id")
                                .and_then(serde_json::Value::as_str)
                                == Some(pane.as_str())
                    }
                    other => h.session.native_id.0 == other.native_id(),
                }
        });
        if let Some(index) = found {
            return Some(HostMatch { index, distance: 0 });
        }
    }
    // 2. Host reports this exact pid as its foreground program.
    if let Some(index) = hosts
        .iter()
        .position(|h| meta_u64(&h.session, META_FOREGROUND_PID) == Some(u64::from(process.pid.0)))
    {
        return Some(HostMatch { index, distance: 0 });
    }
    // 3. Process-tree ancestry walk (closest enclosing host wins, PID reuse checked).
    let ancestry = inspector.ancestry(process.pid);
    for (depth, ancestor) in ancestry.iter().enumerate().skip(1) {
        if let Some(index) = hosts.iter().position(|h| {
            h.session.process.is_some_and(|hp| {
                hp.pid == ancestor.pid && hp.started_at_ms == ancestor.started_at_ms
            })
        }) {
            return Some(HostMatch {
                index,
                distance: depth,
            });
        }
    }
    None
}

impl SessionGraph {
    /// Builds the graph from every connector's detected sessions.
    #[must_use]
    pub fn build(candidates: Vec<Candidate>, inspector: &dyn ProcessInspector) -> Self {
        let mut stale = Vec::new();
        let live: Vec<Candidate> = candidates
            .into_iter()
            .filter(|c| match c.session.process {
                Some(p) if !process_is_live(inspector, p) => {
                    stale.push(Member {
                        connector_id: c.connector_id.clone(),
                        native_id: c.session.native_id.clone(),
                    });
                    false
                }
                _ => true,
            })
            .collect();

        let hosts: Vec<&Candidate> = live
            .iter()
            .filter(|c| c.role == ConnectorRole::Host)
            .collect();
        let agents: Vec<&Candidate> = live
            .iter()
            .filter(|c| c.role == ConnectorRole::Agent)
            .collect();

        // Assign each agent to its closest host; one agent per host (closest wins).
        let mut best_for_host: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (ai, agent) in agents.iter().enumerate() {
            if let Some(m) = match_host(agent, &hosts, inspector) {
                let replace = best_for_host
                    .get(&m.index)
                    .is_none_or(|(_, dist)| m.distance < *dist);
                if replace {
                    best_for_host.insert(m.index, (ai, m.distance));
                }
            }
        }
        let agent_host: BTreeMap<usize, usize> = best_for_host
            .iter()
            .map(|(host, (agent, _))| (*agent, *host))
            .collect();

        let mut endpoints = BTreeMap::new();
        let mut host_foreground = BTreeMap::new();
        let mut agent_wake = BTreeMap::new();
        let mut merged_hosts = BTreeSet::new();
        let pid_anchor = |session: &DetectedSession, key: &str| -> Option<ProcessRef> {
            let raw_pid = meta_u64(session, key)?;
            let pid = Pid(u32::try_from(raw_pid).ok()?);
            let info = inspector.info(pid)?;
            Some(ProcessRef {
                pid: info.pid,
                started_at_ms: info.started_at_ms,
            })
        };
        for (ai, agent) in agents.iter().enumerate() {
            let host = agent_host.get(&ai).map(|hi| hosts[*hi]);
            if let Some(hi) = agent_host.get(&ai) {
                merged_hosts.insert(*hi);
            }
            let ep = merge(host, Some(agent));
            if let Some(h) = host
                && let Some(fg) = pid_anchor(&h.session, META_FOREGROUND_PID)
            {
                host_foreground.insert(ep.id.clone(), fg);
            }
            if let Some(wake) = pid_anchor(&agent.session, META_WAKE_PID) {
                agent_wake.insert(ep.id.clone(), wake);
            }
            endpoints.insert(ep.id.clone(), ep);
        }
        for (hi, host) in hosts.iter().enumerate() {
            if !merged_hosts.contains(&hi) {
                let ep = merge(Some(host), None);
                if let Some(fg) = pid_anchor(&host.session, META_FOREGROUND_PID) {
                    host_foreground.insert(ep.id.clone(), fg);
                }
                endpoints.insert(ep.id.clone(), ep);
            }
        }
        Self {
            endpoints,
            host_foreground,
            agent_wake,
            stale,
        }
    }

    #[must_use]
    pub fn get(&self, id: &EndpointId) -> Option<&GraphEndpoint> {
        self.endpoints.get(id)
    }

    pub fn endpoints(&self) -> impl Iterator<Item = &GraphEndpoint> {
        self.endpoints.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    #[must_use]
    pub fn stale(&self) -> &[Member] {
        &self.stale
    }

    /// Kernel-PID MCP binding: walks the caller's ancestry (pid + start time) upward and returns
    /// the closest endpoint whose agent process, host-reported foreground PID, or enclosing host
    /// process confirms containment. Caller-supplied session arguments and uncorroborated env
    /// markers are never trusted (Law L9).
    #[must_use]
    pub fn bind_pid(&self, inspector: &dyn ProcessInspector, pid: Pid) -> Option<EndpointId> {
        let ancestry = inspector.ancestry(pid);
        if ancestry.is_empty() {
            return None;
        }
        let anchors: Vec<ProcessRef> = ancestry
            .iter()
            .map(|p| ProcessRef {
                pid: p.pid,
                started_at_ms: p.started_at_ms,
            })
            .collect();

        // 1. Direct containment inside a detected agent process, active wake child, or
        //    host-reported foreground PID.
        for &anchor in &anchors {
            if let Some(ep) = self
                .endpoints
                .values()
                .find(|ep| ep.agent_process == Some(anchor))
            {
                return Some(ep.id.clone());
            }
            if let Some(ep) = self
                .endpoints
                .values()
                .find(|ep| self.agent_wake.get(&ep.id) == Some(&anchor))
            {
                return Some(ep.id.clone());
            }
            if let Some(ep) = self
                .endpoints
                .values()
                .find(|ep| self.host_foreground.get(&ep.id) == Some(&anchor))
            {
                return Some(ep.id.clone());
            }
        }

        // 2. Containment inside a host process (only for endpoints without a separate agent
        // process). Env markers are consulted ONLY to disambiguate among endpoints whose own
        // host_process is already confirmed in the caller's ancestry — an unrelated process
        // setting env markers in its own environment can never bind to another session.
        let enclosed_hosts: Vec<&GraphEndpoint> = self
            .endpoints
            .values()
            .filter(|ep| {
                ep.agent_process.is_none()
                    && ep.host_process.is_some_and(|hp| anchors.contains(&hp))
            })
            .collect();
        if enclosed_hosts.is_empty() {
            return None;
        }
        for ancestor in &ancestry {
            let markers = read_markers(inspector, ancestor.pid);
            let Some(marker) = host_marker(&markers) else {
                continue;
            };
            if let Some(ep) = enclosed_hosts.iter().find(|ep| {
                ep.host.as_ref().is_some_and(|h| {
                    h.connector_id == marker.connector_id() && h.native_id.0 == marker.native_id()
                })
            }) {
                return Some(ep.id.clone());
            }
        }
        // Unique enclosing host process fallback (e.g. when a child shim had its env stripped).
        for &anchor in &anchors {
            let mut matching = enclosed_hosts
                .iter()
                .filter(|ep| ep.host_process == Some(anchor));
            if let Some(first) = matching.next()
                && matching.next().is_none()
            {
                return Some(first.id.clone());
            }
        }
        None
    }
}

fn member(c: &Candidate) -> Member {
    Member {
        connector_id: c.connector_id.clone(),
        native_id: c.session.native_id.clone(),
    }
}

fn merge(host: Option<&Candidate>, agent: Option<&&Candidate>) -> GraphEndpoint {
    let agent = agent.copied();
    let anchor = host.or(agent);
    let id = match (host, agent) {
        (Some(h), _) => endpoint_id(&h.connector_id, &h.session.native_id.0),
        (None, Some(a)) => endpoint_id(&a.connector_id, &a.session.native_id.0),
        (None, None) => endpoint_id("none", "none"),
    };
    let mut suppressed = Vec::new();
    let mut ladder = Vec::new();
    let mut note_order = Vec::new();
    let mut context_order = Vec::new();
    let mut guard = None;

    let agent_wake_allowed = agent.is_some_and(|a| {
        if meta_bool(&a.session, META_WAKE_SUPPRESSED) {
            false
        } else {
            a.can_wake
        }
    });
    if let Some(a) = agent
        && meta_bool(&a.session, META_WAKE_SUPPRESSED)
    {
        suppressed.push(format!(
            "{} wake door suppressed by connector",
            a.connector_id
        ));
    }

    match (host, agent) {
        (Some(h), Some(a)) if h.single_writer => {
            // Single-writer rule: the outer orchestrator owns every write.
            ladder.push(member(h));
            note_order.push(member(h));
            context_order.push(member(h));
            context_order.push(member(a));
            suppressed.push(format!(
                "{} rungs suppressed: {} is the single writer",
                a.connector_id, h.connector_id
            ));
        }
        (Some(h), Some(a)) => {
            // Multiplexer host (Herdr): host guard checked first.
            // For ACP agents (e.g. Antigravity `agy` inside Herdr), prefer the live host terminal
            // door (`herdr`) before spawning a background ACP turn (`acp`), stepping down to `acp`
            // only if the host door is unavailable. Native socket agents (`claude-code`, `codex`,
            // `opencode`) keep `[agent, host]`.
            guard = Some(member(h));
            let prefer_host_first =
                a.connector_id == "acp" || meta_bool(&a.session, "acp_resumable");
            if prefer_host_first {
                ladder.push(member(h));
                if agent_wake_allowed {
                    ladder.push(member(a));
                }
            } else {
                if agent_wake_allowed {
                    ladder.push(member(a));
                }
                ladder.push(member(h));
            }
            note_order.push(member(a));
            note_order.push(member(h));
            context_order.push(member(a));
            context_order.push(member(h));
        }
        (Some(h), None) => {
            ladder.push(member(h));
            note_order.push(member(h));
            context_order.push(member(h));
        }
        (None, Some(a)) => {
            if agent_wake_allowed {
                ladder.push(member(a));
            }
            note_order.push(member(a));
            context_order.push(member(a));
        }
        (None, None) => {}
    }

    let wakes_by_itself = ladder.iter().any(|m| {
        [host, agent].into_iter().flatten().any(|c| {
            c.connector_id == m.connector_id && c.session.native_id == m.native_id && c.can_wake
        })
    });

    let title = agent
        .map(|a| a.session.title.clone())
        .filter(|t| !t.is_empty())
        .or_else(|| host.map(|h| h.session.title.clone()))
        .unwrap_or_else(|| "session".to_string());
    let agent_label = agent.map(|a| {
        a.session
            .metadata
            .get(META_AGENT_DISPLAY)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&a.connector_name)
    });
    let runs_in = match (host, agent_label) {
        (Some(h), Some(name)) => format!("{name} in {}", h.connector_name),
        (Some(h), None) => h.connector_name.clone(),
        (None, Some(name)) => name.to_string(),
        (None, None) => String::new(),
    };
    GraphEndpoint {
        id,
        title,
        runs_in,
        host: host.map(member),
        agent: agent.map(member),
        agent_process: agent.and_then(|a| a.session.process),
        host_process: host.and_then(|h| h.session.process),
        guard,
        ladder,
        note_order,
        context_order,
        wakes_by_itself,
        cwd: agent
            .and_then(|a| a.session.cwd.clone())
            .or_else(|| anchor.and_then(|c| c.session.cwd.clone())),
        repo_root: agent
            .and_then(|a| a.session.repo_root.clone())
            .or_else(|| anchor.and_then(|c| c.session.repo_root.clone())),
        suppressed,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn endpoint_id_is_injective_across_punctuation_unicode_and_boundaries() {
        let samples = [
            ("herdr", "a:b"),
            ("herdr", "a/b"),
            ("herdr", "a-b"),
            ("herdr", "a b"),
            ("herdr", "α"),
            ("herdr", "β"),
            ("herdr", "🔥"),
            ("a_b", "c"),
            ("a-b", "c"),
            ("a", "b_c"),
        ];
        let mut seen = BTreeSet::new();
        for (conn, native) in samples {
            let id = endpoint_id(conn, native);
            assert!(id.0.starts_with("ep_"), "expected ep_ prefix: {}", id.0);
            assert_eq!(
                id,
                endpoint_id(conn, native),
                "endpoint_id must be deterministic"
            );
            assert!(
                seen.insert(id.clone()),
                "collision detected for ({conn:?}, {native:?}) -> {}",
                id.0
            );
        }
    }
}
