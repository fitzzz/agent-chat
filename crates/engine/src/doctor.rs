//! `doctor` self-check: audit hash-chain integrity, unresolved ring attempts, tampered holds,
//! secret-store health, sandbox strength, and answerer readiness — content-free.

use agentchat_platform_api::{SandboxStrength, SecretStoreStatus};
use agentchat_ports::{Readiness, StoreError};
use agentchat_protocol::AnsweringMode;
use serde::{Deserialize, Serialize};

use crate::engine::Engine;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub audit_entries: u64,
    pub audit_chain_ok: bool,
    pub audit_tampered_at: Option<u64>,
    pub incomplete_ring_attempts: usize,
    pub pending_holds: usize,
    pub tampered_holds: u32,
    pub secret_store: SecretStoreStatus,
    pub sandbox: SandboxStrength,
    pub answerers: Vec<(AnsweringMode, Readiness)>,
    pub problems: Vec<String>,
    /// LEGACY-INFORM-COMPAT (L-011): content-free count of outbound `Intent::Inform` calls
    /// coerced to `Intent::Ask` in this daemon boot.
    #[serde(default)]
    pub legacy_inform_outbound: u64,
    /// LEGACY-INFORM-COMPAT (L-011): content-free count of authorized inbound wire `Intent::Inform`
    /// envelopes unified onto `Intent::Ask` in this daemon boot.
    #[serde(default)]
    pub legacy_inform_inbound: u64,
}

impl Engine {
    /// Runs every self-check and returns a content-free report.
    pub async fn doctor(&self) -> DoctorReport {
        let mut problems = Vec::new();
        let (audit_entries, audit_chain_ok, audit_tampered_at) =
            match self.inner.store.verify_audit_chain().await {
                Ok(n) => (n, true, None),
                Err(StoreError::AuditTampered { seq }) => {
                    problems.push(format!("audit hash chain broken at entry {seq}"));
                    (0, false, Some(seq))
                }
                Err(e) => {
                    problems.push(format!("audit chain unreadable: {e}"));
                    (0, false, None)
                }
            };
        let incomplete = match self.inner.store.incomplete_ring_attempts().await {
            Ok(v) => {
                let n = v.len();
                if n > 0 {
                    problems.push(format!("{n} session wake(s) never confirmed"));
                }
                n
            }
            Err(e) => {
                problems.push(format!("wake ledger unreadable: {e}"));
                0
            }
        };
        let secret_store = self.inner.platform.secrets.status().await;
        if !matches!(secret_store, SecretStoreStatus::Ready) {
            problems.push("secret store is not ready".to_string());
        }
        let sandbox = self.inner.platform.sandbox.strength();
        let mut answerers = Vec::new();
        for a in &self.inner.answerers {
            let readiness = a.readiness().await;
            if !matches!(readiness, Readiness::Ready) {
                problems.push(format!("{:?} answerer not ready", a.mode()));
            }
            answerers.push((a.mode(), readiness));
        }
        let (
            pending_holds,
            tampered_holds,
            degraded_recovery_keys,
            legacy_inform_outbound,
            legacy_inform_inbound,
        ) = {
            let st = self.state();
            (
                st.holds.len().saturating_add(st.action_holds.len()),
                st.tampered_holds,
                st.degraded_recovery_keys
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                st.legacy_inform_outbound,
                st.legacy_inform_inbound,
            )
        };
        if tampered_holds > 0 {
            problems.push(format!(
                "{tampered_holds} tampered hold record(s) discarded"
            ));
        }
        if !degraded_recovery_keys.is_empty() {
            problems.push(format!(
                "encrypted recovery state could not be read for: {}",
                degraded_recovery_keys.join(", ")
            ));
        }
        DoctorReport {
            ok: audit_chain_ok && problems.is_empty(),
            audit_entries,
            audit_chain_ok,
            audit_tampered_at,
            incomplete_ring_attempts: incomplete,
            pending_holds,
            tampered_holds,
            secret_store,
            sandbox,
            answerers,
            problems,
            legacy_inform_outbound,
            legacy_inform_inbound,
        }
    }
}
