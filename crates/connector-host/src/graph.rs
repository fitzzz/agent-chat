//! `SessionGraph`: OS-agnostic process-tree ancestry deduplication (PLAN §7.2).
//!
//! Uses ONLY `platform-api::ProcessInspector`. Every process is anchored as
//! `ProcessRef { pid, started_at_ms }` so recycled PIDs never collide with old sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use agentchat_connector_api::{ConnectorRole, DetectedSession, NativeSessionId, ProcessRef};
use agentchat_platform_api::{Pid, ProcessInspector};
use agentchat_ports::{EndpointId, EndpointSummary};

use crate::markers::{HostMarker, host_marker, read_markers};
use crate::mcp::MCP_CONNECTOR_ID;

/// Metadata key a host connector sets to the pid of the program in its foreground.
pub const META_FOREGROUND_PID: &str = "foreground_pid";
/// Metadata key an agent connector may set to a specific human-readable agent name (e.g.
/// `"Antigravity"` instead of generic `"MCP"`).
pub const META_AGENT_DISPLAY: &str = "agent_display";
/// Metadata key a connector sets when its own wake door is suppressed (for example Codex
/// `--no-daemon`, a platform without a Codex control socket, or a managed bot without a webhook).
pub const META_WAKE_SUPPRESSED: &str = "wake_suppressed";
/// Metadata key an agent connector sets to the PID of a shared local daemon (such as
/// `codex app-server`) that spawns MCP shims and hooks on behalf of separate TUI processes.
pub const META_SHARED_PARENT_PID: &str = "shared_parent_pid";
/// Metadata key pairing `META_SHARED_PARENT_PID` with its start timestamp (PID-reuse guard).
pub const META_SHARED_PARENT_STARTED_AT_MS: &str = "shared_parent_started_at_ms";
/// Metadata key carrying a native thread identifier (used to disambiguate multiple sessions
/// sharing one kernel-attested `shared_parent_process`).
pub const META_THREAD_ID: &str = "thread_id";
/// Metadata key a host connector sets when `DetectedSession.process` is a shared daemon PID
/// (such as `paseo.pid`) rather than a per-session process. Ancestry alone cannot bind an
/// agent to one row of a shared-daemon host; an exact verified marker is required.
pub const META_SHARED_DAEMON_PID: &str = "shared_daemon_pid";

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
    /// Verified live shared agent-daemon parent (e.g. `codex app-server`) that spawns MCP shims
    /// and hooks on behalf of `agent_process`.
    pub shared_parent_process: Option<ProcessRef>,
    pub host_process: Option<ProcessRef>,
    /// Host whose state (`blocked` / human draft) is checked BEFORE any rung rings.
    pub guard: Option<Member>,
    /// Ordered ring ladder (native agent and host doors; Live MCP runs at Step 1).
    pub ladder: Vec<Member>,
    /// Ordered quiet-note / context order (single-writer restricts it to the host).
    pub note_order: Vec<Member>,
    pub context_order: Vec<Member>,
    /// Enclosing orchestrator owns ALL writes (Paseo, T3 Code) — suppresses live MCP listeners.
    pub single_writer: bool,
    /// Built-in Live MCP session is attached to this endpoint (either primary or merged).
    pub has_mcp: bool,
    /// Native agent or host door can wake this endpoint without an active MCP `listen` call.
    pub native_can_wake: bool,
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

fn meta_str<'a>(session: &'a DetectedSession, key: &str) -> Option<&'a str> {
    session
        .metadata
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
}

fn canonical_opt(path: Option<&Path>) -> Option<PathBuf> {
    path.map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
}

fn cwd_matches(a: Option<&Path>, b: Option<&Path>) -> bool {
    match (a, b) {
        (Some(pa), Some(pb)) => pa == pb || canonical_opt(Some(pa)) == canonical_opt(Some(pb)),
        _ => false,
    }
}

fn shared_parent_of(
    session: &DetectedSession,
    inspector: &dyn ProcessInspector,
) -> Option<ProcessRef> {
    let raw_pid = meta_u64(session, META_SHARED_PARENT_PID)?;
    let pid = Pid(u32::try_from(raw_pid).ok()?);
    let started_at_ms = meta_u64(session, META_SHARED_PARENT_STARTED_AT_MS)?;
    let pref = ProcessRef { pid, started_at_ms };
    process_is_live(inspector, pref).then_some(pref)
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
    // 1. Verified env markers of the kernel-identified agent process or its immediate wrapper
    //    ancestors (Herdr precedence rule).
    let ancestry = inspector.ancestry(process.pid);
    for ancestor in &ancestry {
        let markers = read_markers(inspector, ancestor.pid);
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
                // Only trust a marker if the host process itself is in ancestry OR the host has
                // no process recorded (marker-only hosts like T3 Code) AND it came from the
                // agent process itself (preventing unenclosed spoofing).
                let host_in_ancestry = hosts[index].session.process.is_some_and(|hp| {
                    ancestry
                        .iter()
                        .any(|a| a.pid == hp.pid && a.started_at_ms == hp.started_at_ms)
                });
                let direct_non_mcp =
                    ancestor.pid == process.pid && agent.connector_id != MCP_CONNECTOR_ID;
                if host_in_ancestry || direct_non_mcp {
                    return Some(HostMatch { index, distance: 0 });
                }
            }
        }
    }
    // 2. Host reports this exact pid as its foreground program (must be unique).
    let fg_matches: Vec<usize> = hosts
        .iter()
        .enumerate()
        .filter(|(_, h)| {
            meta_u64(&h.session, META_FOREGROUND_PID) == Some(u64::from(process.pid.0))
        })
        .map(|(i, _)| i)
        .collect();
    if fg_matches.len() == 1 {
        return Some(HostMatch {
            index: fg_matches[0],
            distance: 0,
        });
    }
    // 3. Process-tree ancestry walk (closest enclosing host wins, PID reuse checked).
    //    Shared daemon anchors (e.g. `paseo.pid`) or multiple hosts sharing the same PID
    //    cannot disambiguate rows by ancestry alone — require Step 1's verified marker.
    for (depth, ancestor) in ancestry.iter().enumerate().skip(1) {
        let matched: Vec<usize> = hosts
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                h.session.process.is_some_and(|hp| {
                    hp.pid == ancestor.pid && hp.started_at_ms == ancestor.started_at_ms
                })
            })
            .map(|(i, _)| i)
            .collect();
        if matched.len() == 1 && !meta_bool(&hosts[matched[0]].session, META_SHARED_DAEMON_PID) {
            return Some(HostMatch {
                index: matched[0],
                distance: depth,
            });
        }
    }
    None
}

/// Returns `true` if `agent` descends from a `single_writer` host process that could not be
/// unambiguously matched to a specific host row (e.g. a Paseo child with a missing/stale
/// `PASEO_AGENT_ID` marker). Native writes on such an agent must be suppressed so it cannot
/// bypass the enclosing single-writer orchestrator.
fn has_unresolved_single_writer_ancestor(
    agent: &Candidate,
    hosts: &[&Candidate],
    inspector: &dyn ProcessInspector,
) -> bool {
    let Some(process) = agent.session.process else {
        return false;
    };
    let ancestry = inspector.ancestry(process.pid);
    ancestry.iter().skip(1).any(|ancestor| {
        hosts.iter().any(|h| {
            h.single_writer
                && h.session.process.is_some_and(|hp| {
                    hp.pid == ancestor.pid && hp.started_at_ms == ancestor.started_at_ms
                })
        })
    })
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
        let raw_agents: Vec<&Candidate> = live
            .iter()
            .filter(|c| c.role == ConnectorRole::Agent)
            .collect();

        // Same-process and shared-server-parent agent merge:
        // 1. When a native agent connector (e.g. `claude-code`, `codex --no-daemon`) and built-in
        //    `mcp` share the exact same `ProcessRef`, the native connector remains primary while
        //    `has_mcp` records the live MCP plane alongside it.
        // 2. When a native agent connector records a verified live `shared_parent_process` (e.g.
        //    `codex app-server`, which spawns `agentchat-mcp` on behalf of separate Codex TUI
        //    processes), an `mcp` candidate anchored on that exact `shared_parent_process` merges
        //    into the native endpoint matching its `thread_id` (or canonical `cwd`).
        let proc_key = |p: ProcessRef| (p.pid.0, p.started_at_ms);
        let mut native_procs: BTreeSet<(u32, u64)> = BTreeSet::new();
        let mut native_shared: Vec<(ProcessRef, &Candidate)> = Vec::new();
        for a in &raw_agents {
            if a.connector_id != MCP_CONNECTOR_ID {
                if let Some(p) = a.session.process {
                    native_procs.insert(proc_key(p));
                }
                if let Some(sp) = shared_parent_of(&a.session, inspector) {
                    native_shared.push((sp, a));
                }
            }
        }
        let mut mcp_procs: BTreeSet<(u32, u64)> = BTreeSet::new();
        let mut mcp_candidates: Vec<&Candidate> = Vec::new();
        for a in &raw_agents {
            if a.connector_id == MCP_CONNECTOR_ID {
                if let Some(p) = a.session.process {
                    mcp_procs.insert(proc_key(p));
                }
                mcp_candidates.push(a);
            }
        }
        let shared_matches = |native: &Candidate, sp: ProcessRef, mcp: &Candidate| -> bool {
            if mcp.session.process != Some(sp) {
                return false;
            }
            if let Some(mcp_tid) = meta_str(&mcp.session, META_THREAD_ID) {
                let native_tid = meta_str(&native.session, META_THREAD_ID)
                    .unwrap_or(&native.session.native_id.0);
                return mcp_tid == native_tid;
            }
            cwd_matches(native.session.cwd.as_deref(), mcp.session.cwd.as_deref())
        };
        let agents: Vec<(&Candidate, bool, Option<ProcessRef>)> = raw_agents
            .into_iter()
            .filter_map(|a| {
                if a.connector_id == MCP_CONNECTOR_ID {
                    let same_proc = a
                        .session
                        .process
                        .is_some_and(|p| native_procs.contains(&proc_key(p)));
                    let via_shared = native_shared
                        .iter()
                        .any(|(sp, native)| shared_matches(native, *sp, a));
                    if same_proc || via_shared {
                        None
                    } else {
                        Some((a, true, None))
                    }
                } else {
                    let shared_parent = shared_parent_of(&a.session, inspector);
                    let same_proc_mcp = a
                        .session
                        .process
                        .is_some_and(|p| mcp_procs.contains(&proc_key(p)));
                    let shared_mcp = shared_parent.is_some_and(|sp| {
                        mcp_candidates.iter().any(|mcp| shared_matches(a, sp, mcp))
                    });
                    Some((a, same_proc_mcp || shared_mcp, shared_parent))
                }
            })
            .collect();

        // Assign each agent to its closest host; one agent per host (closest wins).
        let mut best_for_host: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (ai, (agent, _, _)) in agents.iter().enumerate() {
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
        for (ai, (agent, has_mcp, shared_parent)) in agents.iter().enumerate() {
            let host = agent_host.get(&ai).map(|hi| hosts[*hi]);
            if let Some(hi) = agent_host.get(&ai) {
                merged_hosts.insert(*hi);
            }
            let ambiguous_single_writer =
                host.is_none() && has_unresolved_single_writer_ancestor(agent, &hosts, inspector);
            let ep = merge(
                host,
                Some(agent),
                *has_mcp,
                *shared_parent,
                ambiguous_single_writer,
            );
            if let Some(h) = host
                && let Some(fg) = pid_anchor(&h.session, META_FOREGROUND_PID)
            {
                host_foreground.insert(ep.id.clone(), fg);
            }
            endpoints.insert(ep.id.clone(), ep);
        }
        for (hi, host) in hosts.iter().enumerate() {
            if !merged_hosts.contains(&hi) {
                let ep = merge(Some(host), None, false, None, false);
                if let Some(fg) = pid_anchor(&host.session, META_FOREGROUND_PID) {
                    host_foreground.insert(ep.id.clone(), fg);
                }
                endpoints.insert(ep.id.clone(), ep);
            }
        }
        Self {
            endpoints,
            host_foreground,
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
        self.bind_pid_with_cwd(inspector, pid, None)
    }

    /// Kernel-PID MCP binding with optional canonical `cwd` disambiguation strictly among
    /// endpoints whose `agent_process` is ALREADY kernel-attested in `pid`'s ancestry (used so
    /// two multi-window GUI IDE windows sharing one IDE PID bind to distinct endpoints).
    #[must_use]
    pub fn bind_pid_with_cwd(
        &self,
        inspector: &dyn ProcessInspector,
        pid: Pid,
        cwd: Option<&Path>,
    ) -> Option<EndpointId> {
        self.bind_pid_with_hints(inspector, pid, cwd, None)
    }

    /// Kernel-PID MCP/hook binding with optional canonical `cwd` and runtime `session_hint`
    /// disambiguation strictly among endpoints whose `agent_process` or `shared_parent_process`
    /// (e.g. `codex app-server`) is ALREADY kernel-attested in `pid`'s ancestry (Law L9).
    #[must_use]
    pub fn bind_pid_with_hints(
        &self,
        inspector: &dyn ProcessInspector,
        pid: Pid,
        cwd: Option<&Path>,
        session_hint: Option<&str>,
    ) -> Option<EndpointId> {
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

        // 1. Direct containment inside a detected agent process, verified shared server parent,
        //    or host-reported foreground PID.
        for &anchor in &anchors {
            // 1a. Kernel-attested shared server parent (e.g. `codex app-server`) hosting native
            //     endpoints takes priority over an unmerged `ep_mcp_` fallback on that same PID.
            let matching_shared: Vec<&GraphEndpoint> = self
                .endpoints
                .values()
                .filter(|ep| ep.shared_parent_process == Some(anchor))
                .collect();
            let matching_agents: Vec<&GraphEndpoint> = self
                .endpoints
                .values()
                .filter(|ep| ep.agent_process == Some(anchor))
                .collect();

            if !matching_shared.is_empty() {
                if let Some(hint) = session_hint {
                    // Explicit thread hint is mandatory within a kernel-attested shared parent:
                    // match exact native thread first, then exact thread-specific MCP anchor,
                    // and fail closed (None) if unresolved — never substitute another thread.
                    if let Some(exact) = matching_shared
                        .iter()
                        .find(|ep| ep.agent.as_ref().is_some_and(|a| a.native_id.0 == hint))
                    {
                        return Some(exact.id.clone());
                    }
                    if let Some(exact_mcp) = matching_agents.iter().find(|ep| {
                        ep.agent.as_ref().is_some_and(|a| {
                            a.native_id.0 == hint || a.native_id.0.ends_with(&format!("-th-{hint}"))
                        })
                    }) {
                        return Some(exact_mcp.id.clone());
                    }
                    return None;
                }
                // Unhinted call under a shared parent: require a unique verified match.
                if let Some(dir) = cwd {
                    let by_cwd: Vec<&GraphEndpoint> = matching_shared
                        .iter()
                        .copied()
                        .filter(|ep| cwd_matches(ep.cwd.as_deref(), Some(dir)))
                        .collect();
                    if by_cwd.len() == 1 {
                        return Some(by_cwd[0].id.clone());
                    }
                    if by_cwd.len() > 1 {
                        let wakeable: Vec<&GraphEndpoint> =
                            by_cwd.into_iter().filter(|ep| ep.native_can_wake).collect();
                        if wakeable.len() == 1 {
                            return Some(wakeable[0].id.clone());
                        }
                        return None;
                    }
                    // Explicit cwd matched no shared native thread: check unique cwd MCP anchor,
                    // otherwise refuse instead of substituting a different-cwd thread.
                    let mcp_by_cwd: Vec<&GraphEndpoint> = matching_agents
                        .iter()
                        .copied()
                        .filter(|ep| cwd_matches(ep.cwd.as_deref(), Some(dir)))
                        .collect();
                    if mcp_by_cwd.len() == 1 {
                        return Some(mcp_by_cwd[0].id.clone());
                    }
                    return None;
                }
                if matching_shared.len() == 1 && matching_shared[0].native_can_wake {
                    return Some(matching_shared[0].id.clone());
                }
                return None;
            }

            if matching_agents.len() == 1 {
                let only = matching_agents[0];
                if let Some(hint) = session_hint
                    && let Some(a) = &only.agent
                    && a.native_id.0.contains("-th-")
                    && !a.native_id.0.ends_with(&format!("-th-{hint}"))
                    && a.native_id.0 != hint
                {
                    return None;
                }
                return Some(only.id.clone());
            }
            if matching_agents.len() > 1 {
                if let Some(hint) = session_hint {
                    return matching_agents
                        .iter()
                        .find(|ep| {
                            ep.agent.as_ref().is_some_and(|a| {
                                a.native_id.0 == hint
                                    || a.native_id.0.ends_with(&format!("-th-{hint}"))
                            })
                        })
                        .map(|ep| ep.id.clone());
                }
                if let Some(dir) = cwd {
                    let by_cwd: Vec<&GraphEndpoint> = matching_agents
                        .iter()
                        .copied()
                        .filter(|ep| cwd_matches(ep.cwd.as_deref(), Some(dir)))
                        .collect();
                    if by_cwd.len() == 1 {
                        return Some(by_cwd[0].id.clone());
                    }
                }
                return None;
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

fn merge(
    host: Option<&Candidate>,
    agent: Option<&&Candidate>,
    has_mcp: bool,
    shared_parent_process: Option<ProcessRef>,
    ambiguous_single_writer: bool,
) -> GraphEndpoint {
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
    let single_writer = host.is_some_and(|h| h.single_writer);

    // Built-in `mcp` is handled at Step 1 (LiveListener) in `ConnectorHost::ring`, never as a
    // passive native rung in `ladder`.
    let agent_is_native = agent.is_some_and(|a| a.connector_id != MCP_CONNECTOR_ID);
    let agent_wake_allowed = agent.is_some_and(|a| {
        if !agent_is_native
            || ambiguous_single_writer
            || meta_bool(&a.session, META_WAKE_SUPPRESSED)
        {
            false
        } else {
            a.can_wake
        }
    });
    if ambiguous_single_writer {
        suppressed.push(
            "ambiguous single-writer host ancestry; native writes suppressed until marker resolves"
                .to_string(),
        );
    }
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
            if agent_is_native {
                context_order.push(member(a));
            }
            suppressed.push(format!(
                "{} rungs suppressed: {} is the single writer",
                a.connector_id, h.connector_id
            ));
        }
        (Some(h), Some(a)) => {
            // Multiplexer host (Herdr): host guard checked first, then [native agent, host].
            guard = Some(member(h));
            if agent_wake_allowed {
                ladder.push(member(a));
            }
            ladder.push(member(h));
            if agent_is_native {
                note_order.push(member(a));
                context_order.push(member(a));
            }
            note_order.push(member(h));
            context_order.push(member(h));
        }
        (Some(h), None) => {
            // A host session without a working door (a managed bot with no webhook) must not claim
            // that it wakes by itself.
            if meta_bool(&h.session, META_WAKE_SUPPRESSED) {
                suppressed.push(format!("{} has no wake door configured", h.connector_id));
            } else {
                ladder.push(member(h));
            }
            note_order.push(member(h));
            context_order.push(member(h));
        }
        (None, Some(a)) => {
            if agent_wake_allowed {
                ladder.push(member(a));
            }
            // A quiet note is a native write too: an ambiguous single-writer child gets none
            // (#469). Its own MCP `listen` still works, since a listener result only answers a
            // call the agent is already blocked on, and the inbox pull floor stays intact.
            if !ambiguous_single_writer {
                note_order.push(member(a));
            }
            context_order.push(member(a));
        }
        (None, None) => {}
    }

    let native_can_wake = ladder.iter().any(|m| {
        [host, agent].into_iter().flatten().any(|c| {
            c.connector_id != MCP_CONNECTOR_ID
                && c.connector_id == m.connector_id
                && c.session.native_id == m.native_id
                && c.can_wake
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
        shared_parent_process,
        host_process: host.and_then(|h| h.session.process),
        guard,
        ladder,
        note_order,
        context_order,
        single_writer,
        has_mcp,
        native_can_wake,
        wakes_by_itself: native_can_wake,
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
