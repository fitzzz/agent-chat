//! Fast `/proc` process inspector.
//!
//! - Same-UID processes: full info (`stat`, `cmdline`, `exe`, `cwd`).
//! - Other users' processes: only world-readable `stat` fields (name, parent, start time), so
//!   ancestry walks still reach a host started under another account.
//! - Environment: ONLY caller-allowlisted names, ONLY for same-UID processes (zero secret
//!   harvesting).
//! - Anything `/proc` cannot answer falls back to the portable `sysinfo` inspector.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector};
use agentchat_platform_portable::SysinfoInspector;
use agentchat_platform_portable::inspector::{MAX_ANCESTRY_DEPTH, filter_environ};
use zeroize::Zeroizing;

use crate::files::current_euid;

/// TTL for sharing one `/proc` process table walk across connectors within a single discovery pass.
pub const PROC_LIST_CACHE_TTL: Duration = Duration::from_secs(2);

/// Kernel clock ticks per second for `/proc/<pid>/stat` start times (`CONFIG_HZ`-independent
/// `USER_HZ`, fixed at 100 on every mainstream architecture).
pub const USER_HZ: u64 = 100;

/// Fields parsed from `/proc/<pid>/stat`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatFields {
    pub comm: String,
    pub ppid: u32,
    pub start_ticks: u64,
}

/// Parses `/proc/<pid>/stat`; the command name may itself contain spaces and parentheses.
#[must_use]
pub fn parse_stat(content: &str) -> Option<StatFields> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    let comm = content.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = content.get(close + 1..)?.split_whitespace().collect();
    // rest[0] = state (field 3), rest[1] = ppid (field 4), rest[19] = starttime (field 22).
    Some(StatFields {
        comm,
        ppid: rest.get(1)?.parse().ok()?,
        start_ticks: rest.get(19)?.parse().ok()?,
    })
}

/// Parses `btime` (boot time, seconds since the epoch) from `/proc/stat`.
#[must_use]
pub fn parse_btime(content: &str) -> Option<u64> {
    content
        .lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

#[allow(
    clippy::disallowed_types,
    reason = "concrete Linux /proc adapter caches process list with short monotonic TTL"
)]
type ProcListCache = Mutex<Option<(std::time::Instant, Arc<Vec<ProcessInfo>>)>>;

#[derive(Debug)]
pub struct ProcInspector {
    root: PathBuf,
    own_uid: Option<u32>,
    boot_ms: u64,
    fallback: SysinfoInspector,
    cache_ttl: Duration,
    list_cache: ProcListCache,
}

impl Default for ProcInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcInspector {
    #[must_use]
    pub fn new() -> Self {
        Self::with_root(PathBuf::from("/proc"), current_euid())
    }

    /// Reads a `/proc`-shaped tree at `root` (tests use synthetic trees).
    #[must_use]
    pub fn with_root(root: PathBuf, own_uid: Option<u32>) -> Self {
        let boot_ms = std::fs::read_to_string(root.join("stat"))
            .ok()
            .and_then(|s| parse_btime(&s))
            .unwrap_or(0)
            .saturating_mul(1_000);
        Self {
            root,
            own_uid,
            boot_ms,
            fallback: SysinfoInspector::new(),
            cache_ttl: PROC_LIST_CACHE_TTL,
            list_cache: Mutex::new(None),
        }
    }

    /// Overrides the `/proc` snapshot cache TTL (tests can shrink or disable it).
    #[must_use]
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Returns a shared `/proc` process snapshot cached for `cache_ttl` (default 2 s) so all
    /// connectors inside one discovery pass reuse a single `/proc` walk.
    #[allow(
        clippy::disallowed_types,
        reason = "concrete Linux /proc adapter caches process list with short monotonic TTL"
    )]
    #[must_use]
    pub fn list_processes_shared(&self) -> Arc<Vec<ProcessInfo>> {
        let now = std::time::Instant::now();
        if !self.cache_ttl.is_zero() {
            let guard = self.list_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((fetched_at, cached)) = guard.as_ref()
                && now.saturating_duration_since(*fetched_at) < self.cache_ttl
            {
                return Arc::clone(cached);
            }
        }
        let all = Arc::new(self.scan_processes_uncached());
        if !self.cache_ttl.is_zero() {
            let mut guard = self.list_cache.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some((now, Arc::clone(&all)));
        }
        all
    }

    fn scan_processes_uncached(&self) -> Vec<ProcessInfo> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return self.fallback.list_processes();
        };
        let mut all: Vec<ProcessInfo> = entries
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(|pid| {
                // `list_processes()` only discovers the current user's own agent processes;
                // pre-filtering on `/proc/<pid>` UID avoids opening/parsing `/proc/<pid>/stat`
                // for ~1,800 root/kernel worker threads on many-core hosts. Single-PID `info()`
                // and `ancestry()` still read other-UID `stat` for full process-tree walks.
                if self.own_uid.is_some() && !self.same_uid(&self.dir(Pid(pid))) {
                    return None;
                }
                self.read_proc(Pid(pid))
            })
            .collect();
        all.sort_by_key(|p| p.pid);
        all
    }

    fn dir(&self, pid: Pid) -> PathBuf {
        self.root.join(pid.0.to_string())
    }

    fn same_uid(&self, dir: &Path) -> bool {
        match (self.own_uid, std::fs::metadata(dir)) {
            (Some(uid), Ok(meta)) => meta.uid() == uid,
            _ => false,
        }
    }

    fn read_proc(&self, pid: Pid) -> Option<ProcessInfo> {
        let dir = self.dir(pid);
        let stat = parse_stat(&std::fs::read_to_string(dir.join("stat")).ok()?)?;
        let mut info = ProcessInfo {
            pid,
            parent: (stat.ppid != 0).then_some(Pid(stat.ppid)),
            started_at_ms: self
                .boot_ms
                .saturating_add(stat.start_ticks.saturating_mul(1_000) / USER_HZ),
            name: stat.comm,
            exe: None,
            cwd: None,
            cmdline: Vec::new(),
        };
        if self.same_uid(&dir) {
            info.exe = std::fs::read_link(dir.join("exe")).ok();
            info.cwd = std::fs::read_link(dir.join("cwd")).ok();
            info.cmdline = std::fs::read(dir.join("cmdline"))
                .map(|raw| split_nul(&raw))
                .unwrap_or_default();
        }
        Some(info)
    }
}

fn split_nul(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

impl ProcessInspector for ProcInspector {
    fn info(&self, pid: Pid) -> Option<ProcessInfo> {
        self.read_proc(pid).or_else(|| {
            (self.root == Path::new("/proc"))
                .then(|| self.fallback.info(pid))
                .flatten()
        })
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
            next = info.parent;
            out.push(info);
        }
        out
    }

    fn list_processes(&self) -> Vec<ProcessInfo> {
        (*self.list_processes_shared()).clone()
    }

    fn env_vars(&self, pid: Pid, allowlist: &[&str]) -> Vec<(String, Zeroizing<String>)> {
        let dir = self.dir(pid);
        if allowlist.is_empty() || !self.same_uid(&dir) {
            return Vec::new();
        }
        let Ok(raw) = std::fs::read(dir.join("environ")).map(Zeroizing::new) else {
            return Vec::new();
        };
        let entries: Vec<Zeroizing<String>> = raw
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(String::from_utf8_lossy(s).into_owned()))
            .collect();
        filter_environ(entries.iter().map(|e| e.as_str()), allowlist)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_proc(root: &Path, pid: u32, comm: &str, ppid: u32, start: u64, env: &[u8]) {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let mut fields = vec!["S".to_string(), ppid.to_string()];
        fields.extend((0..17).map(|_| "0".to_string()));
        fields.push(start.to_string());
        fields.push("0".to_string());
        std::fs::write(
            dir.join("stat"),
            format!("{pid} ({comm}) {}", fields.join(" ")),
        )
        .unwrap();
        std::fs::write(dir.join("cmdline"), format!("{comm}\0--flag\0")).unwrap();
        std::fs::write(dir.join("environ"), env).unwrap();
    }

    #[test]
    fn parses_stat_with_hostile_comm() {
        let s = "42 (evil) (name) S 7 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0";
        let f = parse_stat(s).unwrap();
        assert_eq!(f.comm, "evil) (name");
        assert_eq!(f.ppid, 7);
        assert_eq!(f.start_ticks, 12345);
        assert_eq!(
            parse_btime("cpu 1\nbtime 1700000000\n"),
            Some(1_700_000_000)
        );
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn synthetic_tree_ancestry_and_env_allowlist() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("stat"), "btime 1000\n").unwrap();
        fake_proc(root.path(), 1, "systemd", 0, 1, b"");
        fake_proc(
            root.path(),
            10,
            "hc",
            1,
            100,
            b"HC_TERMINAL_ID=t1\0SECRET=nope\0",
        );
        fake_proc(
            root.path(),
            20,
            "claude",
            10,
            250,
            b"HC_TERMINAL_ID=t1\0AWS_SECRET_ACCESS_KEY=x\0",
        );
        let inspector = ProcInspector::with_root(root.path().to_path_buf(), current_euid());
        let chain: Vec<u32> = inspector
            .ancestry(Pid(20))
            .iter()
            .map(|p| p.pid.0)
            .collect();
        assert_eq!(chain, [20, 10, 1]);
        let claude = inspector.info(Pid(20)).unwrap();
        assert_eq!(claude.name, "claude");
        assert_eq!(claude.cmdline, ["claude", "--flag"]);
        assert_eq!(claude.started_at_ms, 1_000_000 + 2_500);
        let env = inspector.env_vars(Pid(20), &["HC_TERMINAL_ID"]);
        assert_eq!(env.len(), 1);
        assert_eq!(env[0].0, "HC_TERMINAL_ID");
        assert_eq!(env[0].1.as_str(), "t1");
        assert!(inspector.env_vars(Pid(20), &[]).is_empty());
        assert_eq!(inspector.list_processes().len(), 3);
        assert!(inspector.info(Pid(999)).is_none());
    }

    #[test]
    fn other_uid_gets_stat_only_and_no_env() {
        let root = tempfile::tempdir().unwrap();
        fake_proc(root.path(), 5, "rootd", 1, 1, b"TOKEN=x\0");
        let me = current_euid().unwrap();
        let inspector =
            ProcInspector::with_root(root.path().to_path_buf(), Some(me.wrapping_add(1)));
        let info = inspector.info(Pid(5)).unwrap();
        assert!(info.cmdline.is_empty());
        assert!(info.exe.is_none());
        assert!(inspector.env_vars(Pid(5), &["TOKEN"]).is_empty());
        assert!(
            inspector.list_processes().is_empty(),
            "list_processes must pre-filter other-UID entries while info() stays available for ancestry"
        );
    }

    #[test]
    fn real_proc_sees_this_process() {
        let inspector = ProcInspector::new();
        let me = inspector.info(Pid(std::process::id())).unwrap();
        assert!(me.exe.is_some());
        assert!(!me.cmdline.is_empty());
        assert!(me.started_at_ms > 0);
        assert!(inspector.ancestry(Pid(std::process::id())).len() >= 2);
    }

    #[test]
    fn list_processes_shares_cached_snapshot_within_ttl_and_refreshes_after() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("stat"), "btime 1000\n").unwrap();
        fake_proc(root.path(), 1, "systemd", 0, 1, b"");
        let inspector = ProcInspector::with_root(root.path().to_path_buf(), current_euid())
            .with_cache_ttl(Duration::from_millis(80));
        let first = inspector.list_processes_shared();
        assert_eq!(first.len(), 1);
        // Add a new PID while cache is still hot -> shared Arc pointer is reused without re-scan.
        fake_proc(root.path(), 2, "worker", 1, 50, b"");
        let second = inspector.list_processes_shared();
        assert!(
            Arc::ptr_eq(&first, &second),
            "within TTL, list_processes_shared must reuse the cached Arc snapshot"
        );
        assert_eq!(second.len(), 1);
        // Single-PID info() always bypasses list cache so liveness checks stay immediate.
        assert_eq!(inspector.info(Pid(2)).unwrap().name, "worker");
        // After TTL expires, list_processes_shared rescans /proc and sees the new process.
        std::thread::sleep(Duration::from_millis(95));
        let third = inspector.list_processes_shared();
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(third.len(), 2);
    }
}
