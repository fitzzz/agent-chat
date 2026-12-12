//! Machine-readable `UpdateReport` (`UPDATE_CONTRACT_VERSION = 1`) and human output formatting.

use agentchat_brand::Brand;
use serde::{Deserialize, Serialize};

/// Independent JSON contract version for `agentchat update --json`.
pub const UPDATE_CONTRACT_VERSION: u32 = 1;

/// Level of cryptographic/integrity verification performed on the release payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationLevel {
    /// Verified against a pinned Ed25519 signature over `release.json` plus SHA-256.
    SignedManifest,
    /// Verified against HTTPS `release.json` or `SHA256SUMS` SHA-256 digest only.
    Sha256Only,
    /// Local `--from` directory verified against local `SHA256SUMS`.
    LocalSha256,
    /// Local `--from` directory with no `SHA256SUMS` file.
    LocalUnsigned,
    /// No payload downloaded or verified (e.g. `--check` or `up_to_date`).
    None,
}

/// Summary of read-only client harness configuration drift after an update.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDriftSummary {
    pub checked: bool,
    #[serde(default)]
    pub drifted_clients: Vec<String>,
    pub planned_edits: usize,
    pub claude_channel_preserved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_command: Option<String>,
}

/// Summary of a live MCP shim session observed via `daemon.status`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedShimReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(default)]
    pub shim_epoch: u32,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub restart_level: String,
}

/// Advisory describing whether already-open agent sessions need a restart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartAdvisory {
    /// `"none"`, `"recommended"`, or `"required"`.
    pub level: String,
    pub stale_shim_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Machine-readable report emitted by `agentchat update --json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateReport {
    pub contract_version: u32,
    pub status: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub applied: bool,
    pub source: String,
    pub bin_dir: String,
    pub verification_level: VerificationLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    pub installed_binaries: Vec<String>,
    pub restarted_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restart_pending: Vec<String>,
    pub clients_applied: bool,
    pub config_drift: ConfigDriftSummary,
    #[serde(default)]
    pub connected_shims: Vec<ConnectedShimReport>,
    pub restart_advisory: RestartAdvisory,
    pub notes: Vec<String>,
}

impl UpdateReport {
    /// Constructs a baseline report with `UPDATE_CONTRACT_VERSION = 1` and sensible defaults.
    #[must_use]
    pub fn new(
        status: impl Into<String>,
        current_version: impl Into<String>,
        latest_version: Option<String>,
        source: impl Into<String>,
        bin_dir: impl Into<String>,
    ) -> Self {
        Self {
            contract_version: UPDATE_CONTRACT_VERSION,
            status: status.into(),
            current_version: current_version.into(),
            latest_version,
            update_available: false,
            applied: false,
            source: source.into(),
            bin_dir: bin_dir.into(),
            verification_level: VerificationLevel::None,
            archive: None,
            sha256: None,
            tx_id: None,
            installed_binaries: Vec::new(),
            restarted_services: Vec::new(),
            restart_pending: Vec::new(),
            clients_applied: false,
            config_drift: ConfigDriftSummary::default(),
            connected_shims: Vec::new(),
            restart_advisory: RestartAdvisory {
                level: "none".to_string(),
                stale_shim_count: 0,
                message: None,
            },
            notes: Vec::new(),
        }
    }
}

/// Prints a calm, human-readable summary of an `UpdateReport`.
pub fn print_human_report(report: &UpdateReport, check_only: bool) {
    let brand = Brand::CURRENT.display_name;
    let cur = format!("v{}", report.current_version);
    if check_only {
        match report.status.as_str() {
            "update_available" => {
                match &report.latest_version {
                    Some(latest) => println!("Update available: {cur} -> v{latest}"),
                    None => println!("Update available from {} (current {cur})", report.source),
                }
                println!("Run `{} update` to install.", Brand::CURRENT.bin_cli);
            }
            "unknown" => {
                println!(
                    "Could not determine latest version from {} (current {cur}).",
                    report.source
                );
            }
            _ => {
                println!("{brand} is up to date ({cur}).");
            }
        }
        for note in &report.notes {
            println!("Note: {note}");
        }
        return;
    }

    if !report.applied {
        println!("{brand} is already up to date ({cur}).");
        for note in &report.notes {
            println!("Note: {note}");
        }
        return;
    }

    if report.status == "rolled_back" {
        match &report.latest_version {
            Some(restored) => println!("Rolled back {brand}: {cur} -> v{restored}"),
            None => println!("Rolled back {brand} from {cur}"),
        }
    } else {
        match &report.latest_version {
            Some(latest) if latest != &report.current_version => {
                println!("Updated {brand}: {cur} -> v{latest}");
            }
            Some(latest) => {
                println!("Reinstalled {brand} v{latest}");
            }
            None => {
                println!("Updated {brand} from {}", report.source);
            }
        }
    }
    if let Some(sha) = &report.sha256 {
        println!("  Verified:  {}", short_sha256(sha));
    }
    println!(
        "  Installed: {} ({})",
        report.installed_binaries.join(", "),
        report.bin_dir
    );
    if !report.restarted_services.is_empty() {
        println!(
            "  Services:  restarted {}",
            report.restarted_services.join(", ")
        );
    }
    if !report.restart_pending.is_empty() {
        println!(
            "  Pending:   restart required for {}",
            report.restart_pending.join(", ")
        );
    }
    if report.clients_applied {
        println!("  Clients:   applied planned harness config updates");
    } else if report.config_drift.planned_edits > 0 {
        let cmd = report
            .config_drift
            .apply_command
            .as_deref()
            .unwrap_or("agentchat update --apply-clients");
        println!(
            "  Clients:   {} config edit(s) available for {} (run `{cmd}`)",
            report.config_drift.planned_edits,
            report.config_drift.drifted_clients.join(", ")
        );
    }
    if let Some(msg) = &report.restart_advisory.message {
        println!("  Sessions:  {msg}");
    }
    for note in &report.notes {
        println!("  Note:      {note}");
    }
}

#[must_use]
pub fn short_sha256(hex_digest: &str) -> String {
    if hex_digest.len() == 64 {
        format!("sha256 {}...{}", &hex_digest[..8], &hex_digest[56..])
    } else {
        format!("sha256 {hex_digest}")
    }
}
