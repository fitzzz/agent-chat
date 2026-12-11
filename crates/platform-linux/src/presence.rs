//! User presence through polkit (`pkcheck --allow-user-interaction`), degrading to the typed
//! confirmation code when the polkit action is not installed.

use std::path::PathBuf;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, PresenceProof, UserPresence};
use async_trait::async_trait;

use crate::command::CommandRunner;

/// Polkit action id guarding approvals (`<reverse_dns>.approve-action`).
#[must_use]
pub fn action_id(brand: &Brand) -> String {
    format!("{}.approve-action", brand.reverse_dns)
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
        let sanitized_reason: String = reason
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let mut args = vec![
            "--action-id".into(),
            self.action_id.clone(),
            "--process".into(),
            std::process::id().to_string(),
            "--allow-user-interaction".into(),
        ];
        if !sanitized_reason.is_empty() {
            args.push("--details".into());
            args.push("reason".into());
            args.push(sanitized_reason);
        }
        let out = self.runner.run("pkcheck", &args).await?;
        // pkcheck(1): 0 authorized, 1 error, 2 not authorized, 3 dialog dismissed.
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
            _ => Err(PlatformError::Io(format!(
                "pkcheck failed: {}",
                out.stderr.trim()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::fake::FakeRunner;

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
    fn packaged_policy_declares_the_action() {
        let policy = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/linux/dev.agentchat.policy"
        ))
        .unwrap();
        assert!(policy.contains(&format!("<action id=\"{}\">", action_id(&Brand::CURRENT))));
        assert!(
            policy.contains("<allow_active>auth_self</allow_active>")
                || policy.contains("<allow_active>auth_self_keep</allow_active>")
        );
    }
}
