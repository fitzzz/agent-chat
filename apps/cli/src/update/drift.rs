//! Post-update read-only client harness drift check (`clients list --json` -> `clients plan --json`)
//! preserving opt-in `--claude-channel`, and optional `--apply-clients` via `--plan-stdin --yes`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use agentchat_brand::Brand;
use serde::Deserialize;
use serde_json::Value;

use crate::CliError;
use crate::update::report::ConfigDriftSummary;
use crate::update::service::CommandRunner;
use crate::update::{APPLY_CLIENTS_TIMEOUT, PlatformTarget, SUBPROCESS_TIMEOUT};

#[derive(Debug, Deserialize)]
struct ClientsListDto {
    clients: Vec<ClientEntryDto>,
}

#[derive(Debug, Deserialize)]
struct ClientEntryDto {
    id: String,
    configured: bool,
    #[serde(default)]
    files: Vec<ClientFileDto>,
}

#[derive(Debug, Deserialize)]
struct ClientFileDto {
    #[serde(default)]
    role: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    real_path: String,
    #[serde(default)]
    exists: bool,
}

#[derive(Debug, Deserialize)]
struct ClientPlanDto {
    #[serde(default)]
    edits: Vec<PlannedEditDto>,
}

#[derive(Debug, Deserialize)]
struct PlannedEditDto {
    #[serde(default)]
    harness: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    before_sha256: Option<String>,
    #[serde(default)]
    after_sha256: Option<String>,
    #[serde(default)]
    deltas: Vec<Value>,
}

/// Detects whether Claude Code's MCP config currently opts in to `--claude-channel`.
fn detect_claude_channel_opt_in(clients: &[ClientEntryDto], brand: &Brand) -> bool {
    let Some(claude) = clients.iter().find(|c| c.id == "claude" && c.configured) else {
        return false;
    };
    for file in &claude.files {
        if file.role != "mcp" || !file.exists {
            continue;
        }
        let target_path = if !file.real_path.is_empty() {
            &file.real_path
        } else {
            &file.path
        };
        if target_path.is_empty() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(target_path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let has_flag = doc
            .get("mcpServers")
            .and_then(|m| m.get(brand.slug))
            .and_then(|entry| entry.get("args"))
            .and_then(Value::as_array)
            .is_some_and(|args| {
                args.iter()
                    .any(|arg| arg.as_str() == Some("--claude-channel"))
            });
        if has_flag {
            return true;
        }
    }
    false
}

/// Always runs a read-only drift check via `<new_cli> clients list --json` and
/// `<new_cli> clients plan --enable <configured> [--claude-channel] --json`.
///
/// Applies edits ONLY when `apply_clients == true`, piping the exact plan JSON into
/// `<new_cli> clients apply --plan-stdin --yes --json`.
///
/// # Errors
/// Fails when `apply_clients == true` and listing, planning, or applying fails. When
/// `apply_clients == false`, drift probe failures degrade gracefully to notes.
pub async fn check_and_optionally_apply_client_drift(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    apply_clients: bool,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
) -> Result<(ConfigDriftSummary, bool), CliError> {
    let new_cli = bin_dir.join(format!("{}{}", brand.bin_cli, platform.exe_suffix));
    let new_cli_str = new_cli.to_string_lossy().into_owned();

    let list_out = runner
        .run(
            &new_cli_str,
            &["clients", "list", "--json"],
            None,
            SUBPROCESS_TIMEOUT,
        )
        .await;

    if !list_out.available || !list_out.success {
        if apply_clients {
            return Err(CliError::Io(format!(
                "updated CLI failed to list client harnesses: {}",
                list_out.stderr.trim()
            )));
        }
        return Ok((ConfigDriftSummary::default(), false));
    }

    let parsed: ClientsListDto = match serde_json::from_str(&list_out.stdout) {
        Ok(p) => p,
        Err(e) => {
            if apply_clients {
                return Err(CliError::Io(format!("parse `clients list --json`: {e}")));
            }
            notes.push(format!("Skipped client drift check ({e})."));
            return Ok((ConfigDriftSummary::default(), false));
        }
    };

    let preserve_claude_channel = detect_claude_channel_opt_in(&parsed.clients, brand);
    let configured_ids: Vec<String> = parsed
        .clients
        .into_iter()
        .filter(|c| c.configured)
        .map(|c| c.id)
        .collect();

    if configured_ids.is_empty() {
        if apply_clients {
            notes.push("No client harnesses are configured yet; skipped `--apply-clients`.".into());
        }
        return Ok((
            ConfigDriftSummary {
                checked: true,
                drifted_clients: Vec::new(),
                planned_edits: 0,
                claude_channel_preserved: false,
                apply_command: None,
            },
            false,
        ));
    }

    let joined = configured_ids.join(",");
    let mut plan_args: Vec<&str> = vec!["clients", "plan", "--enable", &joined];
    if preserve_claude_channel {
        plan_args.push("--claude-channel");
    }
    plan_args.push("--json");

    let plan_out = runner
        .run(&new_cli_str, &plan_args, None, SUBPROCESS_TIMEOUT)
        .await;
    if !plan_out.available || !plan_out.success {
        if apply_clients {
            return Err(CliError::Io(format!(
                "`{} {}` failed: {}",
                brand.bin_cli,
                plan_args.join(" "),
                plan_out.stderr.trim()
            )));
        }
        notes.push(format!(
            "Could not run client config drift check: {}",
            plan_out.stderr.trim()
        ));
        return Ok((ConfigDriftSummary::default(), false));
    }

    let plan_doc: ClientPlanDto = serde_json::from_str(&plan_out.stdout)
        .map_err(|e| CliError::Io(format!("parse `clients plan --json`: {e}")))?;

    let mut drifted_set = BTreeSet::new();
    let mut planned_edits = 0usize;
    for edit in &plan_doc.edits {
        let is_real_change = edit.before_sha256 != edit.after_sha256
            || !edit.deltas.is_empty()
            || matches!(
                edit.action.to_ascii_lowercase().as_str(),
                "create" | "delete" | "update"
            );
        if is_real_change {
            planned_edits += 1;
            if !edit.harness.is_empty() {
                drifted_set.insert(edit.harness.clone());
            }
        }
    }
    let drifted_clients: Vec<String> = drifted_set.into_iter().collect();

    let apply_command = if planned_edits > 0 {
        Some(format!("{} update --apply-clients", brand.bin_cli))
    } else {
        None
    };

    let summary = ConfigDriftSummary {
        checked: true,
        drifted_clients,
        planned_edits,
        claude_channel_preserved: preserve_claude_channel,
        apply_command,
    };

    if !apply_clients {
        return Ok((summary, false));
    }
    if planned_edits == 0 {
        notes.push("Configured client harnesses are already up to date.".into());
        return Ok((summary, false));
    }

    let apply_out = runner
        .run(
            &new_cli_str,
            &["clients", "apply", "--plan-stdin", "--yes", "--json"],
            Some(plan_out.stdout.as_bytes()),
            APPLY_CLIENTS_TIMEOUT,
        )
        .await;
    if !apply_out.available || !apply_out.success {
        return Err(CliError::Io(format!(
            "`{} clients apply --plan-stdin --yes --json` failed: {}",
            brand.bin_cli,
            apply_out.stderr.trim()
        )));
    }

    Ok((summary, true))
}
