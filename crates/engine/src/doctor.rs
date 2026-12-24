//! `doctor` self-check: audit hash-chain integrity, unresolved ring attempts, tampered holds,
//! secret-store health, sandbox strength, and answerer readiness — content-free.

use std::collections::BTreeSet;

use agentchat_platform_api::{RuntimeProfile, SandboxStrength, SecretStoreStatus};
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
    /// Number of active group chats hosted by this daemon (ICR GROUP-CHAT-001).
    #[serde(default)]
    pub groups_hosted: u32,
    /// Number of legacy (non-`room_v1`) members across active hosted group chats.
    #[serde(default)]
    pub group_legacy_members: u32,
    /// Cumulative sequence gaps observed across guest group chats during this boot.
    #[serde(default)]
    pub group_seq_gaps: u64,
    /// Cumulative hub auto-streak breaker trips during this boot.
    #[serde(default)]
    pub group_breaker_trips: u64,
    /// Unread messages waiting in inboxes that a read by their agent could not release now.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub withheld_inbox_count: u32,
    /// Connected `agentchat-mcp` processes that are not bound to any session.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub unbound_shims: u32,
    /// Present only in a managed container, so ordinary reports keep their exact shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile: Option<String>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl Engine {
    /// Unread messages, across all sessions, that a read by their agent could not release now.
    fn withheld_inbox_count(&self) -> u32 {
        let endpoints: BTreeSet<_> = self
            .state()
            .inbox
            .iter()
            .filter_map(|e| e.endpoint.clone())
            .collect();
        let now = self.now();
        endpoints
            .iter()
            .map(|ep| {
                let guard_admits_live = self.guard_status(ep).admits_live();
                self.state().blocked_inbox_count(ep, now, guard_admits_live)
            })
            .fold(0, u32::saturating_add)
    }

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
                problems.push(format!(
                    "{} answerer not ready",
                    crate::settings::human_mode_label(a.mode())
                ));
            }
            answerers.push((a.mode(), readiness));
        }
        let (
            pending_holds,
            tampered_holds,
            degraded_recovery_keys,
            legacy_inform_outbound,
            legacy_inform_inbound,
            groups_hosted,
            group_legacy_members,
            group_seq_gaps,
            group_breaker_trips,
        ) = {
            let st = self.state();
            let active_rooms: Vec<_> = st.host_rooms.values().filter(|r| r.active).collect();
            let groups_hosted = u32::try_from(active_rooms.len()).unwrap_or(u32::MAX);
            let legacy_count: usize = active_rooms
                .iter()
                .map(|r| r.members.values().filter(|m| m.legacy).count())
                .sum();
            let group_legacy_members = u32::try_from(legacy_count).unwrap_or(u32::MAX);
            (
                st.holds.len().saturating_add(st.action_holds.len()),
                st.tampered_holds,
                st.degraded_recovery_keys
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                st.legacy_inform_outbound,
                st.legacy_inform_inbound,
                groups_hosted,
                group_legacy_members,
                st.group_seq_gaps,
                st.group_breaker_trips,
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
            groups_hosted,
            group_legacy_members,
            group_seq_gaps,
            group_breaker_trips,
            withheld_inbox_count: self.withheld_inbox_count(),
            unbound_shims: u32::try_from(
                self.state()
                    .connected_shims
                    .values()
                    .filter(|shim| shim.endpoint.is_none())
                    .count(),
            )
            .unwrap_or(u32::MAX),
            runtime_profile: match self.inner.platform.caps.runtime_profile {
                RuntimeProfile::Standard => None,
                RuntimeProfile::Grokbot => Some("grokbot".to_string()),
            },
        }
    }
}
