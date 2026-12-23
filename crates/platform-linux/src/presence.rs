//! User presence through polkit (`pkcheck --allow-user-interaction`), degrading to the typed
//! confirmation code when the polkit action is not installed.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, PresenceProof, UserPresence};
use async_trait::async_trait;

use crate::command::CommandRunner;

/// Standard system directory where polkit action policies live.
pub const POLKIT_POLICY_DIR: &str = "/usr/share/polkit-1/actions";

/// Polkit action id guarding approvals (`<reverse_dns>.approve-action`).
#[must_use]
pub fn action_id(brand: &Brand) -> String {
    format!("{}.approve-action", brand.reverse_dns)
}

/// Polkit policy XML declaring `<reverse_dns>.approve-action` (`auth_self`).
///
/// Kept byte-identical to `packaging/linux/dev.agentchat.policy` by a unit test.
#[must_use]
pub fn polkit_policy(brand: &Brand) -> String {
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE policyconfig PUBLIC\n",
            " \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n",
            " \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n",
            "<policyconfig>\n",
            "  <vendor>{vendor}</vendor>\n",
            "  <action id=\"{action}\">\n",
            "    <description>Approve a teammate's agent request</description>\n",
            "    <message>Confirm it is you making this {vendor} change</message>\n",
            "    <icon_name>{slug}-needs-you-symbolic</icon_name>\n",
            "    <defaults>\n",
            "      <allow_any>no</allow_any>\n",
            "      <allow_inactive>no</allow_inactive>\n",
            "      <allow_active>auth_self</allow_active>\n",
            "    </defaults>\n",
            "  </action>\n",
            "</policyconfig>\n",
        ),
        vendor = brand.display_name,
        action = action_id(brand),
        slug = brand.slug,
    )
}

#[derive(Clone)]
pub struct PkcheckPresence {
    action_id: String,
    policy_file: PathBuf,
    runner: Arc<dyn CommandRunner>,
}

impl std::fmt::Debug for PkcheckPresence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkcheckPresence")
            .field("action_id", &self.action_id)
            .finish_non_exhaustive()
    }
}

/// Maximum bytes read from a polkit policy file while validating its declared action ID.
const MAX_POLICY_FILE_BYTES: u64 = 64 * 1024;

/// Parses the real UID (first column) from a `/proc/<pid>/status` `Uid:` line.
fn parse_real_uid(status_content: &str) -> Option<u32> {
    status_content
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|uid| uid.parse::<u32>().ok())
}

/// Builds the `pkcheck --process` subject string `<pid>,<start-time>,<uid>` per `pkcheck(1)`
/// `NOTES` (avoiding PID-reuse races), falling back to `<pid>` only if `/proc` is unavailable.
fn process_subject_arg(proc_self: &Path, pid: u32) -> String {
    let start_ticks = std::fs::read_to_string(proc_self.join("stat"))
        .ok()
        .and_then(|content| crate::procfs::parse_stat(&content))
        .map(|fields| fields.start_ticks);
    let real_uid = std::fs::read_to_string(proc_self.join("status"))
        .ok()
        .and_then(|content| parse_real_uid(&content));
    match (start_ticks, real_uid) {
        (Some(start), Some(uid)) => format!("{pid},{start},{uid}"),
        _ => pid.to_string(),
    }
}

impl PkcheckPresence {
    /// `policy_dir` is normally `/usr/share/polkit-1/actions`.
    #[must_use]
    pub fn new(brand: &Brand, policy_dir: PathBuf, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            action_id: action_id(brand),
            policy_file: policy_dir.join(format!("{}.policy", brand.reverse_dns)),
            runner,
        }
    }

    fn has_valid_policy_file(&self) -> bool {
        if !self.policy_file.is_file() {
            return false;
        }
        let Ok(file) = std::fs::File::open(&self.policy_file) else {
            return false;
        };
        let mut content = String::new();
        if file
            .take(MAX_POLICY_FILE_BYTES)
            .read_to_string(&mut content)
            .is_err()
        {
            return false;
        }
        content.contains(&self.action_id)
    }
}

#[async_trait]
impl UserPresence for PkcheckPresence {
    async fn available(&self) -> bool {
        self.unavailable_reason().await.is_none()
    }

    async fn unavailable_reason(&self) -> Option<String> {
        if self.runner.find("pkcheck").is_none() {
            return Some("polkit pkcheck is not installed".to_string());
        }
        if !self.has_valid_policy_file() {
            return Some("polkit policy file is missing or invalid".to_string());
        }
        None
    }

    async fn verify(&self, reason: &str) -> Result<PresenceProof, PlatformError> {
        if let Some(unavailable) = self.unavailable_reason().await {
            return Err(PlatformError::Unsupported(unavailable));
        }
        tracing::info!(%reason, "requesting polkit user presence");
        // Never pass `--details` / `-d` to `pkcheck`: polkitd restricts details to UID 0 /
        // trusted callers and rejects unprivileged per-user daemons with exit 127
        // ("Only trusted callers can pass details").
        let process_arg = process_subject_arg(Path::new("/proc/self"), std::process::id());
        let args = vec![
            "--action-id".into(),
            self.action_id.clone(),
            "--process".into(),
            process_arg,
            "--allow-user-interaction".into(),
        ];
        let out = self.runner.run("pkcheck", &args).await?;
        // pkcheck(1):
        //   0: authorized
        //   1: not authorized
        //   2: no authentication agent is available
        //   3: dialog dismissed / cancelled
        //   127 (or other): caller/runtime error
        match out.status {
            Some(0) => {
                // Best-effort revoke temporary polkit authorization so unrelated standing
                // permission changes cannot reuse a cached approval even if an older policy used
                // `auth_self_keep`.
                let _ = self
                    .runner
                    .run("pkcheck", &["--revoke-temp".to_string()])
                    .await;
                Ok(PresenceProof {
                    method: "polkit".to_string(),
                    verified: true,
                })
            }
            Some(1) => Err(PlatformError::PermissionDenied(
                "polkit denied the approval".into(),
            )),
            Some(2) => Err(PlatformError::Unsupported(
                "no polkit authentication agent is available".into(),
            )),
            Some(3) => Err(PlatformError::PresenceCancelled),
            status => {
                let detail = out.stderr.trim();
                tracing::warn!(?status, stderr = %detail, "pkcheck presence check failed");
                if detail.is_empty() {
                    Err(PlatformError::Io(format!(
                        "pkcheck failed with status {status:?}"
                    )))
                } else {
                    Err(PlatformError::Io(format!("pkcheck failed: {detail}")))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::fake::FakeRunner;

    fn write_valid_policy(dir: &Path) {
        std::fs::write(
            dir.join("dev.agentchat.policy"),
            polkit_policy(&Brand::CURRENT),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn never_passes_details_and_uses_process_triple() {
        let dir = tempfile::tempdir().unwrap();
        write_valid_policy(dir.path());
        let runner = Arc::new(FakeRunner::with(&["pkcheck"]));
        let p = PkcheckPresence::new(&Brand::CURRENT, dir.path().to_path_buf(), runner.clone());

        let proof = p
            .verify("Allow your other computers to make changes without asking")
            .await
            .unwrap();
        assert!(proof.verified);
        assert_eq!(proof.method, "polkit");

        let calls = runner.calls();
        assert_eq!(calls.len(), 2, "expected verify + --revoke-temp calls");
        assert_eq!(calls[0].0, "pkcheck");
        assert_eq!(calls[0].1[0], "--action-id");
        assert_eq!(calls[0].1[1], "dev.agentchat.approve-action");
        assert_eq!(calls[0].1[2], "--process");
        let proc_parts: Vec<&str> = calls[0].1[3].split(',').collect();
        assert_eq!(
            proc_parts.len(),
            3,
            "expected <pid>,<start-time>,<uid> on Linux, got {:?}",
            calls[0].1[3]
        );
        assert_eq!(proc_parts[0], std::process::id().to_string());
        assert!(proc_parts[1].parse::<u64>().is_ok());
        assert!(proc_parts[2].parse::<u32>().is_ok());
        assert_eq!(calls[0].1[4], "--allow-user-interaction");
        assert_eq!(calls[0].1.len(), 5);
        for (_, args, _) in &calls {
            assert!(
                !args.iter().any(|a| a == "--details" || a == "-d"),
                "pkcheck must never receive --details/-d from an unprivileged daemon: {args:?}"
            );
        }
        assert_eq!(calls[1].0, "pkcheck");
        assert_eq!(calls[1].1, vec!["--revoke-temp".to_string()]);
    }

    #[test]
    fn process_subject_arg_parses_synthetic_proc_and_falls_back_to_pid() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(process_subject_arg(dir.path(), 4242), "4242");

        // Hostile comm with spaces and parentheses; field 22 (start_ticks) = 987654.
        let mut fields = vec!["S", "1"];
        fields.extend(std::iter::repeat_n("0", 17));
        fields.push("987654");
        fields.push("0");
        std::fs::write(
            dir.path().join("stat"),
            format!("4242 (agent (chat) d) {}", fields.join(" ")),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("status"),
            "Name:\tagentchatd\nUid:\t1000\t1000\t1000\t1000\n",
        )
        .unwrap();
        assert_eq!(process_subject_arg(dir.path(), 4242), "4242,987654,1000");
    }

    #[tokio::test]
    async fn maps_pkcheck_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        write_valid_policy(dir.path());
        let runner = Arc::new(FakeRunner::with(&["pkcheck"]));
        let p = PkcheckPresence::new(&Brand::CURRENT, dir.path().to_path_buf(), runner.clone());
        assert!(p.available().await);
        assert_eq!(p.unavailable_reason().await, None);
        assert!(p.verify("approve").await.unwrap().verified);
        assert_eq!(runner.calls()[0].1[1], "dev.agentchat.approve-action");

        // pkcheck(1): exit 1 = not authorized (denied).
        runner.script("pkcheck", 1, "");
        assert!(matches!(
            p.verify("x").await,
            Err(PlatformError::PermissionDenied(_))
        ));

        // pkcheck(1): exit 2 = no authentication agent available.
        runner.script("pkcheck", 2, "");
        assert_eq!(
            p.verify("x").await,
            Err(PlatformError::Unsupported(
                "no polkit authentication agent is available".to_string()
            ))
        );

        // pkcheck(1): exit 3 = dialog dismissed / user cancelled.
        runner.script("pkcheck", 3, "");
        assert_eq!(p.verify("x").await, Err(PlatformError::PresenceCancelled));

        runner.script_with_stderr(
            "pkcheck",
            127,
            "",
            "Only trusted callers can pass details\n",
        );
        match p.verify("x").await {
            Err(PlatformError::Io(msg)) => {
                assert!(
                    msg.contains("Only trusted callers can pass details"),
                    "stderr should be preserved: {msg}"
                );
            }
            other => panic!("expected PlatformError::Io for exit 127, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unavailable_reasons_distinguish_missing_pkcheck_and_missing_or_invalid_policy() {
        let dir = tempfile::tempdir().unwrap();

        // Missing pkcheck takes precedence even if policy is also absent.
        let no_pkcheck = PkcheckPresence::new(
            &Brand::CURRENT,
            dir.path().to_path_buf(),
            Arc::new(FakeRunner::with(&[])),
        );
        assert!(!no_pkcheck.available().await);
        assert_eq!(
            no_pkcheck.unavailable_reason().await.as_deref(),
            Some("polkit pkcheck is not installed")
        );
        assert_eq!(
            no_pkcheck.verify("x").await,
            Err(PlatformError::Unsupported(
                "polkit pkcheck is not installed".to_string()
            ))
        );

        // pkcheck installed, policy file missing.
        let p = PkcheckPresence::new(
            &Brand::CURRENT,
            dir.path().to_path_buf(),
            Arc::new(FakeRunner::with(&["pkcheck"])),
        );
        assert!(!p.available().await);
        assert_eq!(
            p.unavailable_reason().await.as_deref(),
            Some("polkit policy file is missing or invalid")
        );
        assert_eq!(
            p.verify("x").await,
            Err(PlatformError::Unsupported(
                "polkit policy file is missing or invalid".to_string()
            ))
        );

        // Empty or stub policy file without the action ID is also rejected.
        std::fs::write(dir.path().join("dev.agentchat.policy"), "").unwrap();
        assert!(!p.available().await);
        assert_eq!(
            p.unavailable_reason().await.as_deref(),
            Some("polkit policy file is missing or invalid")
        );

        std::fs::write(dir.path().join("dev.agentchat.policy"), "<policyconfig/>").unwrap();
        assert!(!p.available().await);
        assert_eq!(
            p.unavailable_reason().await.as_deref(),
            Some("polkit policy file is missing or invalid")
        );

        // Valid policy file declaring the expected action ID becomes available.
        write_valid_policy(dir.path());
        assert!(p.available().await);
        assert_eq!(p.unavailable_reason().await, None);
    }

    #[test]
    fn packaged_policy_declares_the_action_and_matches_template() {
        let policy = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/linux/dev.agentchat.policy"
        ))
        .unwrap();
        assert_eq!(policy, polkit_policy(&Brand::CURRENT));
        assert!(policy.contains(&format!("<action id=\"{}\">", action_id(&Brand::CURRENT))));
        assert!(
            policy.contains("<message>Confirm it is you making this Agent Chat change</message>")
        );
        assert!(
            policy.contains("<allow_active>auth_self</allow_active>")
                || policy.contains("<allow_active>auth_self_keep</allow_active>")
        );
    }
}
