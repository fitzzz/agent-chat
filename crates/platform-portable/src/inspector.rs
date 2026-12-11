//! `sysinfo`-backed process inspector (works on Linux, macOS, and Windows).

use std::sync::Mutex;

use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use zeroize::Zeroizing;

/// Longest ancestry walk (guards against PID cycles in racy snapshots).
pub const MAX_ANCESTRY_DEPTH: usize = 64;

#[derive(Debug)]
pub struct SysinfoInspector {
    system: Mutex<Option<System>>,
}

impl Default for SysinfoInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl SysinfoInspector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            system: Mutex::new(System::new().ok()),
        }
    }

    fn with_system<R>(&self, f: impl FnOnce(&mut System) -> R) -> Option<R> {
        let mut guard = self.system.lock().ok()?;
        guard.as_mut().map(f)
    }

    fn refresh(system: &mut System, pids: Option<&[sysinfo::Pid]>, environ: bool) {
        let mut kind = ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::Always);
        if environ {
            kind = kind.with_environ(UpdateKind::Always);
        }
        let which = pids.map_or(ProcessesToUpdate::All, ProcessesToUpdate::Some);
        system.refresh_processes_specifics(which, true, kind);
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
}

impl ProcessInspector for SysinfoInspector {
    fn info(&self, pid: Pid) -> Option<ProcessInfo> {
        let target = sysinfo::Pid::from_u32(pid.0);
        self.with_system(|s| {
            Self::refresh(s, Some(&[target]), false);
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
        self.with_system(|s| {
            Self::refresh(s, None, false);
            let mut all: Vec<ProcessInfo> = s
                .processes()
                .iter()
                .map(|(pid, p)| Self::convert(*pid, p))
                .collect();
            all.sort_by_key(|p| p.pid);
            all
        })
        .unwrap_or_default()
    }

    fn env_vars(&self, pid: Pid, allowlist: &[&str]) -> Vec<(String, Zeroizing<String>)> {
        if allowlist.is_empty() {
            return Vec::new();
        }
        let target = sysinfo::Pid::from_u32(pid.0);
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

/// Keeps only `NAME=value` entries whose name is allowlisted (first occurrence wins).
#[must_use]
pub fn filter_environ<I, S>(entries: I, allowlist: &[&str]) -> Vec<(String, Zeroizing<String>)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<(String, Zeroizing<String>)> = Vec::new();
    for entry in entries {
        let entry = entry.as_ref();
        let Some((name, value)) = entry.split_once('=') else {
            continue;
        };
        if allowlist.contains(&name) && !out.iter().any(|(n, _)| n == name) {
            out.push((name.to_string(), Zeroizing::new(value.to_string())));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_own_process_and_ancestry() {
        let me = Pid(std::process::id());
        let inspector = SysinfoInspector::new();
        let info = inspector.info(me).expect("own process visible");
        assert_eq!(info.pid, me);
        assert!(info.started_at_ms > 0);
        let chain = inspector.ancestry(me);
        assert_eq!(chain.first().map(|p| p.pid), Some(me));
        assert!(!inspector.list_processes().is_empty());
    }

    #[test]
    fn environ_filter_is_allowlist_only() {
        let env = [
            "HOME=/h",
            "SECRET=x",
            "HC_TERMINAL_ID=7",
            "HOME=/other",
            "junk",
        ];
        let got = filter_environ(env, &["HOME", "HC_TERMINAL_ID"]);
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["HOME", "HC_TERMINAL_ID"]);
        assert_eq!(got[0].1.as_str(), "/h");
        assert!(filter_environ(env, &[]).is_empty());
    }
}
