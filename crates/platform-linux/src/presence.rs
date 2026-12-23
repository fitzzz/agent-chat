//! User presence through polkit (`pkcheck --allow-user-interaction`), degrading to the typed
//! confirmation code when the polkit action is not installed.

use std::path::PathBuf;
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
            "    <message>Confirm it is you approving this request from a teammate's agent</message>\n",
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
}

#[async_trait]
impl UserPresence for PkcheckPresence {
    async fn available(&self) -> bool {
        self.runner.find("pkcheck").is_some() && self.policy_file.is_file()
    }

    async fn verify(&self, reason: &str) -> Result<PresenceProof, PlatformError> {
        if !self.available().await {
            return Err(PlatformError::Unsupported(
                "polkit approval action is not installed".to_string(),
            ));
        }
        tracing::info!(%reason, "requesting polkit user presence");
        // Never pass `--details` / `-d` to `pkcheck`: polkitd restricts details to UID 0 /
        // trusted callers and rejects unprivileged per-user daemons with exit 127
        // ("Only trusted callers can pass details").
        let args = vec![
            "--action-id".into(),
            self.action_id.clone(),
            "--process".into(),
            std::process::id().to_string(),
            "--allow-user-interaction".into(),
        ];
        let out = self.runner.run("pkcheck", &args).await?;
        // pkcheck(1): 0 authorized, 1 error, 2 not authorized, 3 dialog dismissed, 127 caller error.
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
            Some(2) => Err(PlatformError::PermissionDenied(
                "polkit denied the approval".into(),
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

    #[tokio::test]
    async fn never_passes_details_even_with_non_empty_reason() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dev.agentchat.policy"), "<policyconfig/>").unwrap();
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
        assert_eq!(
            calls[0].1,
            vec![
                "--action-id".to_string(),
                "dev.agentchat.approve-action".to_string(),
                "--process".to_string(),
                std::process::id().to_string(),
                "--allow-user-interaction".to_string(),
            ]
        );
        for (_, args, _) in &calls {
            assert!(
                !args.iter().any(|a| a == "--details" || a == "-d"),
                "pkcheck must never receive --details/-d from an unprivileged daemon: {args:?}"
            );
        }
        assert_eq!(calls[1].0, "pkcheck");
        assert_eq!(calls[1].1, vec!["--revoke-temp".to_string()]);
    }

    #[tokio::test]
    async fn maps_pkcheck_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dev.agentchat.policy"), "<policyconfig/>").unwrap();
        let runner = Arc::new(FakeRunner::with(&["pkcheck"]));
        let p = PkcheckPresence::new(&Brand::CURRENT, dir.path().to_path_buf(), runner.clone());
        assert!(p.available().await);
        assert!(p.verify("approve").await.unwrap().verified);
        assert_eq!(runner.calls()[0].1[1], "dev.agentchat.approve-action");

        runner.script("pkcheck", 2, "");
        assert!(matches!(
            p.verify("x").await,
            Err(PlatformError::PermissionDenied(_))
        ));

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
    async fn unavailable_without_policy() {
        let dir = tempfile::tempdir().unwrap();
        let p = PkcheckPresence::new(
            &Brand::CURRENT,
            dir.path().to_path_buf(),
            Arc::new(FakeRunner::with(&["pkcheck"])),
        );
        assert!(!p.available().await);
        assert!(matches!(
            p.verify("x").await,
            Err(PlatformError::Unsupported(_))
        ));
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
            policy.contains("<allow_active>auth_self</allow_active>")
                || policy.contains("<allow_active>auth_self_keep</allow_active>")
        );
    }
}
