//! Cached, same-UID `sysinfo`-backed process inspector for macOS.
//!
//! - `list_processes()` caches a same-UID filtered snapshot for [`PROC_LIST_CACHE_TTL`] (2 s) so
//!   all connectors inside one discovery pass reuse a single process-table scan instead of walking
//!   ~800 system daemons repeatedly.
//! - `info(pid)` and `ancestry(pid)` remain live per-PID queries reusing the inspector's `System`
//!   handle, stopping at [`MAX_ANCESTRY_DEPTH`] or PID cycles.
//! - `env_vars(pid, allowlist)` verifies same-UID ownership on the long-lived `System` handle
//!   before allocating an ephemeral `System` instance for `environ` so foreign/root PIDs never
//!   trigger allocations and unrelated secrets are never retained in memory.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector};
use agentchat_platform_portable::current_user_id;
use agentchat_platform_portable::inspector::{MAX_ANCESTRY_DEPTH, filter_environ};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, Uid, UpdateKind};
use zeroize::Zeroizing;

/// TTL for sharing one macOS process-table snapshot across connectors within a single discovery
/// pass.
pub const PROC_LIST_CACHE_TTL: Duration = Duration::from_secs(2);

#[allow(
    clippy::disallowed_types,
    reason = "concrete macOS process inspector caches process list with short monotonic TTL"
)]
type ProcListCache = Mutex<Option<(std::time::Instant, Arc<Vec<ProcessInfo>>)>>;

#[derive(Debug)]
pub struct MacosProcessInspector {
    system: Mutex<Option<System>>,
    own_uid: Option<Uid>,
    cache_ttl: Duration,
    list_cache: ProcListCache,
}

impl Default for MacosProcessInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl MacosProcessInspector {
    /// Creates a macOS process inspector pre-configured with the current user's UID and
    /// [`PROC_LIST_CACHE_TTL`].
    #[must_use]
    pub fn new() -> Self {
        let own_uid = current_user_id().and_then(|s| s.parse::<Uid>().ok());
        Self::with_own_uid(own_uid)
    }

    /// Creates an inspector filtering `list_processes()` and `env_vars()` to `own_uid`.
    #[must_use]
    pub fn with_own_uid(own_uid: Option<Uid>) -> Self {
        Self {
            system: Mutex::new(System::new().ok()),
            own_uid,
            cache_ttl: PROC_LIST_CACHE_TTL,
            list_cache: Mutex::new(None),
        }
    }

    /// Overrides the process-list snapshot cache TTL (tests can shrink or disable it).
    #[must_use]
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    fn with_system<R>(&self, f: impl FnOnce(&mut System) -> R) -> Option<R> {
        let mut guard = self
            .system
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_mut().map(f)
    }

    fn refresh(system: &mut System, pids: Option<&[sysinfo::Pid]>) {
        let kind = ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::Always)
            .with_user(UpdateKind::OnlyIfNotSet);
        let which = pids.map_or(ProcessesToUpdate::All, ProcessesToUpdate::Some);
        system.refresh_processes_specifics(which, true, kind);
    }

    fn matches_own_uid(&self, process: &sysinfo::Process) -> bool {
        match (&self.own_uid, process.user_id()) {
            (Some(expected), Some(actual)) => actual == expected,
            // Fail-open to keeping the process only when the OS does not populate user_id.
            _ => true,
        }
    }

    fn is_same_uid_target(&self, target: sysinfo::Pid) -> bool {
        self.with_system(|s| {
            s.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[target]),
                true,
                ProcessRefreshKind::nothing().with_user(UpdateKind::OnlyIfNotSet),
            );
            let Some(process) = s.process(target) else {
                return false;
            };
            self.matches_own_uid(process)
        })
        .unwrap_or(false)
    }

    fn convert(pid: sysinfo::Pid, p: &sysinfo::Process) -> ProcessInfo {
        ProcessInfo {
            pid: Pid(pid.as_u32()),
            parent: p.parent().map(|pp| Pid(pp.as_u32())),
            started_at_ms: p.start_time().saturating_mul(1_000),
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(std::path::Path::to_path_buf),
            cwd: p.cwd().map(std::path::Path::to_path_buf),
            cmdline: p
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
        }
    }

    /// Returns a shared same-UID process snapshot cached for `cache_ttl` (default 2 s).
    #[allow(
        clippy::disallowed_types,
        reason = "concrete macOS process inspector caches process list with short monotonic TTL"
    )]
    #[must_use]
    pub fn list_processes_shared(&self) -> Arc<Vec<ProcessInfo>> {
        let now = std::time::Instant::now();
        if !self.cache_ttl.is_zero() {
            let guard = self
                .list_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((fetched_at, cached)) = guard.as_ref()
                && now.saturating_duration_since(*fetched_at) < self.cache_ttl
            {
                return Arc::clone(cached);
            }
        }
        let all = Arc::new(self.scan_processes_uncached());
        if !self.cache_ttl.is_zero() {
            let fetched_at = std::time::Instant::now();
            let mut guard = self
                .list_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some((fetched_at, Arc::clone(&all)));
        }
        all
    }

    fn scan_processes_uncached(&self) -> Vec<ProcessInfo> {
        self.with_system(|s| {
            Self::refresh(s, None);
            let mut all: Vec<ProcessInfo> = s
                .processes()
                .iter()
                .filter(|(_, p)| self.matches_own_uid(p))
                .map(|(pid, p)| Self::convert(*pid, p))
                .collect();
            all.sort_by_key(|p| p.pid);
            all
        })
        .unwrap_or_default()
    }
}

impl ProcessInspector for MacosProcessInspector {
    fn info(&self, pid: Pid) -> Option<ProcessInfo> {
        let target = sysinfo::Pid::from_u32(pid.0);
        self.with_system(|s| {
            Self::refresh(s, Some(&[target]));
            s.process(target).map(|p| Self::convert(target, p))
        })
        .flatten()
    }

    fn ancestry(&self, pid: Pid) -> Vec<ProcessInfo> {
        let mut out: Vec<ProcessInfo> = Vec::new();
        let mut next = Some(pid);
        while let Some(current) = next {
            if out.len() >= MAX_ANCESTRY_DEPTH || out.iter().any(|p| p.pid == current) {
                break;
            }
            let Some(info) = self.info(current) else {
                break;
            };
            next = info.parent.filter(|p| p.0 != 0);
            out.push(info);
        }
        out
    }

    fn list_processes(&self) -> Vec<ProcessInfo> {
        (*self.list_processes_shared()).clone()
    }

    fn env_vars(&self, pid: Pid, allowlist: &[&str]) -> Vec<(String, Zeroizing<String>)> {
        if allowlist.is_empty() {
            return Vec::new();
        }
        let target = sysinfo::Pid::from_u32(pid.0);
        if !self.is_same_uid_target(target) {
            return Vec::new();
        }
        // Use an ephemeral System instance so full process environments (which may contain
        // unrelated secrets) are never retained in the long-lived inspector cache.
        let Ok(mut ephemeral) = System::new() else {
            return Vec::new();
        };
        ephemeral.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[target]),
            true,
            ProcessRefreshKind::nothing().with_environ(UpdateKind::Always),
        );
        ephemeral
            .process(target)
            .map(|p| filter_environ(p.environ().iter().map(|e| e.to_string_lossy()), allowlist))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_own_process_and_ancestry() {
        let me = Pid(std::process::id());
        let inspector = MacosProcessInspector::new();
        let info = inspector.info(me).expect("own process visible");
        assert_eq!(info.pid, me);
        assert!(info.started_at_ms > 0);
        let chain = inspector.ancestry(me);
        assert_eq!(chain.first().map(|p| p.pid), Some(me));
        assert!(
            inspector.list_processes().iter().any(|p| p.pid == me),
            "own process must appear in same-UID list_processes()"
        );
    }

    #[test]
    fn list_processes_reuses_cache_within_ttl_and_refreshes_after() {
        let inspector = MacosProcessInspector::new().with_cache_ttl(Duration::from_millis(120));
        let first = inspector.list_processes_shared();
        assert!(!first.is_empty());
        let second = inspector.list_processes_shared();
        assert!(
            Arc::ptr_eq(&first, &second),
            "within TTL, list_processes_shared must reuse the cached Arc snapshot"
        );
        std::thread::sleep(Duration::from_millis(140));
        let third = inspector.list_processes_shared();
        assert!(
            !Arc::ptr_eq(&first, &third),
            "after TTL expires, list_processes_shared must refresh the snapshot"
        );
    }

    #[test]
    fn env_vars_is_allowlist_only_and_skips_foreign_uid() {
        let me = Pid(std::process::id());
        let inspector = MacosProcessInspector::new();
        assert!(inspector.env_vars(me, &[]).is_empty());

        let env = inspector.env_vars(me, &["PATH", "HOME"]);
        assert!(
            env.iter().all(|(k, _)| k == "PATH" || k == "HOME"),
            "env_vars must only return allowlisted keys: {env:?}"
        );
        if std::env::var_os("PATH").is_some() {
            assert!(
                env.iter().any(|(k, _)| k == "PATH"),
                "expected PATH from own process environment"
            );
        }

        // Foreign UID must be filtered out of both list_processes() and env_vars().
        if let Some(uid_num) = current_user_id().and_then(|s| s.parse::<u32>().ok())
            && let Ok(other_uid) = uid_num.wrapping_add(1).to_string().parse::<Uid>()
        {
            let foreign = MacosProcessInspector::with_own_uid(Some(other_uid));
            assert!(
                !foreign.list_processes().iter().any(|p| p.pid == me),
                "foreign-UID inspector must filter out own process in list_processes()"
            );
            assert!(
                foreign.env_vars(me, &["PATH", "HOME"]).is_empty(),
                "foreign-UID inspector must not return env_vars for another user's PID"
            );
        }
    }
}
