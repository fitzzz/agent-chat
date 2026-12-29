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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub change_reasons: Vec<String>,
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

/// Formats an installer-matched human-readable summary of an `UpdateReport`.
///
/// When `streamed_header_and_core` is `true`, the `🤖 Agent Chat` header and already-streamed
/// progress rows (`Release`, `Verified`, `Updated`, `Services`) are omitted so only the remaining
/// status, client-drift, session-reload, and note rows are emitted cleanly below them.
#[must_use]
pub fn format_human_report(
    report: &UpdateReport,
    check_only: bool,
    color: bool,
    header_already_printed: bool,
    streamed_core: bool,
) -> String {
    use crate::update::progress::{format_header, format_next, format_ok, format_warn};

    let brand = Brand::CURRENT.display_name;
    let cur = format!("v{}", report.current_version);
    let mut lines: Vec<String> = Vec::new();

    if !header_already_printed {
        lines.push(format_header(brand, color));
    }

    if check_only {
        match report.status.as_str() {
            "update_available" => {
                lines.push(format_ok("Current", &cur, color));
                let avail = match (&report.latest_version, &report.sha256) {
                    (Some(latest), Some(sha)) => {
                        format!("v{latest} ({})", short_sha256(sha))
                    }
                    (Some(latest), None) => format!("v{latest}"),
                    (None, _) => format!("Available from {}", report.source),
                };
                lines.push(format_next("Available", &avail, color));
                lines.push(format_next(
                    "Next step",
                    &format!("{} update", Brand::CURRENT.bin_cli),
                    color,
                ));
            }
            "unknown" => {
                lines.push(format_warn(
                    "Release",
                    &format!(
                        "Could not determine latest version from {} (current {cur})",
                        report.source
                    ),
                    color,
                ));
            }
            _ => {
                lines.push(format_ok("Up to date", &cur, color));
            }
        }
        for note in &report.notes {
            lines.push(format_warn("Note", note, color));
        }
        lines.push(String::new());
        return lines.join("\n");
    }

    if !report.applied {
        if !streamed_core {
            lines.push(format_ok("Up to date", &cur, color));
            if !report.restarted_services.is_empty() {
                lines.push(format_ok(
                    "Services",
                    &format!("Started {}", report.restarted_services.join(", ")),
                    color,
                ));
            }
            if !report.restart_pending.is_empty() {
                lines.push(format_warn(
                    "Pending",
                    &format!("Restart required for {}", report.restart_pending.join(", ")),
                    color,
                ));
            }
        }
        append_post_update_rows(&mut lines, report, color, false);
        lines.push(String::new());
        return lines.join("\n");
    }

    if !streamed_core {
        if report.status == "rolled_back" {
            let msg = match &report.latest_version {
                Some(restored) => format!("{cur} -> v{restored} in {}", report.bin_dir),
                None => format!("Restored previous release in {}", report.bin_dir),
            };
            lines.push(format_ok("Rolled back", &msg, color));
        } else {
            let release_msg = match &report.latest_version {
                Some(latest) if latest != &report.current_version => {
                    format!("{cur} -> v{latest}")
                }
                Some(latest) => format!("v{latest} (reinstalled)"),
                None => report.source.clone(),
            };
            lines.push(format_ok("Release", &release_msg, color));
        }
        if let Some(sha) = &report.sha256 {
            lines.push(format_ok("Verified", &short_sha256(sha), color));
        }
        let target_label = report
            .latest_version
            .as_deref()
            .map_or_else(|| cur.clone(), |v| format!("v{v}"));
        lines.push(format_ok(
            "Updated",
            &format!(
                "{target_label} in {} ({} binaries)",
                report.bin_dir,
                report.installed_binaries.len()
            ),
            color,
        ));
        if !report.restarted_services.is_empty() {
            lines.push(format_ok(
                "Services",
                &format!("Restarted {}", report.restarted_services.join(", ")),
                color,
            ));
        }
        if !report.restart_pending.is_empty() {
            lines.push(format_warn(
                "Pending",
                &format!("Restart required for {}", report.restart_pending.join(", ")),
                color,
            ));
        }
    }

    append_post_update_rows(&mut lines, report, color, false);
    lines.push(String::new());
    lines.join("\n")
}

/// Formats the `! Clients` drift line and its plain-English change reasons directly beneath it.
#[must_use]
pub fn format_client_drift_lines(drift: &ConfigDriftSummary, color: bool) -> Vec<String> {
    use crate::update::progress::{format_detail, format_warn};

    let noun = if drift.planned_edits == 1 {
        "edit"
    } else {
        "edits"
    };
    let mut lines = vec![format_warn(
        "Clients",
        &format!(
            "{} config {noun} available ({})",
            drift.planned_edits,
            drift.drifted_clients.join(", ")
        ),
        color,
    )];
    for reason in &drift.change_reasons {
        lines.push(format_detail(reason, color));
    }
    lines
}

/// Formats post-update tail rows (`Clients` result / `Next step`, `Sessions`, `Note`) with a
/// trailing newline, omitting the `! Clients` + reason block when already displayed before an
/// inline prompt.
#[must_use]
pub fn format_post_update_tail(
    report: &UpdateReport,
    color: bool,
    clients_header_already_printed: bool,
) -> String {
    let mut lines = Vec::new();
    append_post_update_rows(&mut lines, report, color, clients_header_already_printed);
    lines.push(String::new());
    lines.join("\n")
}

fn append_post_update_rows(
    lines: &mut Vec<String>,
    report: &UpdateReport,
    color: bool,
    clients_header_already_printed: bool,
) {
    use crate::update::progress::{format_next, format_ok, format_warn};

    if report.clients_applied {
        lines.push(format_ok(
            "Clients",
            "Applied planned harness config updates",
            color,
        ));
    } else if report.config_drift.planned_edits > 0 {
        if !clients_header_already_printed {
            lines.extend(format_client_drift_lines(&report.config_drift, color));
        }
        let cmd = report
            .config_drift
            .apply_command
            .as_deref()
            .unwrap_or("agentchat update --apply-clients");
        lines.push(format_next("Next step", cmd, color));
    }
    if let Some(msg) = &report.restart_advisory.message {
        lines.push(format_warn("Sessions", msg, color));
    }
    for note in &report.notes {
        lines.push(format_warn("Note", note, color));
    }
}

/// Prints a calm, installer-matched human-readable summary of an `UpdateReport`.
pub fn print_human_report(
    report: &UpdateReport,
    check_only: bool,
    color: bool,
    header_already_printed: bool,
    streamed_core: bool,
) {
    print!(
        "{}",
        format_human_report(
            report,
            check_only,
            color,
            header_already_printed,
            streamed_core,
        )
    );
}

#[must_use]
pub fn short_sha256(hex_digest: &str) -> String {
    if hex_digest.len() == 64 {
        format!("sha256 {}...{}", &hex_digest[..8], &hex_digest[56..])
    } else {
        format!("sha256 {hex_digest}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_report_matches_installer_layout_without_duplicate_header() {
        let mut r = UpdateReport::new(
            "updated",
            "0.126",
            Some("0.127".into()),
            "https://releases.example",
            "/home/u/.local/bin",
        );
        r.applied = true;
        r.sha256 = Some("14df693927c932c7ad7e1b4cc414f7c03c6cec76bb5487b223bac68416308c8a".into());
        r.installed_binaries = vec!["agentchat".into(), "agentchatd".into()];
        r.restarted_services = vec!["agentchatd".into()];
        r.config_drift.planned_edits = 2;
        r.config_drift.drifted_clients = vec!["agy".into(), "claude".into()];

        let full = format_human_report(&r, false, false, false, false);
        assert!(full.contains("🤖 Agent Chat"));
        assert!(full.contains("✓ Release    v0.126 -> v0.127"));
        assert!(full.contains("✓ Verified   sha256 14df6939...16308c8a"));
        assert!(full.contains("✓ Updated    v0.127 in /home/u/.local/bin (2 binaries)"));
        assert!(full.contains("✓ Services   Restarted agentchatd"));
        assert!(full.contains("! Clients    2 config edits available (agy, claude)"));
        assert!(full.contains("→ Next step  agentchat update --apply-clients"));

        // When interactive progress already streamed header + core rows, only post-update rows print.
        let tail = format_human_report(&r, false, false, true, true);
        assert!(!tail.contains("🤖 Agent Chat"));
        assert!(!tail.contains("✓ Verified"));
        assert!(tail.contains("! Clients    2 config edits available (agy, claude)"));

        // Plain-English change reasons render right below `! Clients` and serialize additively.
        let empty_json = serde_json::to_string(&r.config_drift).unwrap();
        assert!(
            !empty_json.contains("change_reasons"),
            "empty change_reasons should be omitted for backwards compatibility: {empty_json}"
        );
        r.config_drift.change_reasons = vec![
            "Raise Agent Chat hook timeout to 35s so harnesses don't cut off 30s approval waits"
                .into(),
        ];
        let with_reasons = format_human_report(&r, false, false, true, true);
        assert!(with_reasons.contains(
            "  ! Clients    2 config edits available (agy, claude)\n               · Raise Agent Chat hook timeout to 35s so harnesses don't cut off 30s approval waits\n  → Next step  agentchat update --apply-clients"
        ));

        // After an inline prompt declines, `! Clients` is not duplicated and `→ Next step` prints.
        let declined_tail = format_post_update_tail(&r, false, true);
        assert!(!declined_tail.contains("! Clients"));
        assert!(declined_tail.contains("→ Next step  agentchat update --apply-clients"));

        // After an inline prompt accepts, `✓ Clients` prints without `→ Next step`.
        r.clients_applied = true;
        let accepted_tail = format_post_update_tail(&r, false, true);
        assert!(accepted_tail.contains("✓ Clients    Applied planned harness config updates"));
        assert!(!accepted_tail.contains("Next step"));
    }
}
