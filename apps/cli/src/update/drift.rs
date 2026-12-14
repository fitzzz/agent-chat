//! Post-update read-only client harness drift check (`clients list --json` -> `clients plan --json`)
//! preserving opt-in `--claude-channel`, and optional `--apply-clients` via `--plan-stdin --yes`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use agentchat_brand::Brand;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::CliError;
use crate::clients::{HOOK_TIMEOUT_SECONDS, OPENCODE_MCP_TIMEOUT_MS};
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
    disabled: bool,
    #[serde(default)]
    claude_channel: bool,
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
    has_blocked: bool,
    #[serde(default)]
    edits: Vec<PlannedEditDto>,
}

#[derive(Debug, Deserialize)]
struct DeltaDto {
    #[serde(default)]
    op: String,
    #[serde(default)]
    key_path: String,
    #[serde(default)]
    before: Option<Value>,
    #[serde(default)]
    after: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct PlannedEditDto {
    #[serde(default)]
    harness: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    blocked: Option<Value>,
    #[serde(default)]
    before_sha256: Option<String>,
    #[serde(default)]
    after_sha256: Option<String>,
    #[serde(default)]
    deltas: Vec<DeltaDto>,
}

/// Planned client config update ready to apply via `clients apply --plan-stdin --yes --json`.
#[derive(Clone, Debug)]
pub(crate) struct PendingClientPlan {
    bin_dir: PathBuf,
    plan_json: Option<String>,
    writable_ids: Vec<String>,
    preserve_claude_channel: bool,
}

fn push_unique(out: &mut Vec<String>, reason: impl Into<String>) {
    let reason = reason.into();
    if !out.iter().any(|existing| existing == &reason) {
        out.push(reason);
    }
}

fn first_hook_spec(val: &Value) -> Option<&Map<String, Value>> {
    match val {
        Value::Object(obj) => {
            if obj.contains_key("command")
                || obj.contains_key("type")
                || obj.contains_key("timeout")
            {
                return Some(obj);
            }
            if let Some(Value::Array(inner)) = obj.get("hooks") {
                return inner.iter().find_map(first_hook_spec);
            }
            None
        }
        Value::Array(arr) => arr.iter().find_map(first_hook_spec),
        _ => None,
    }
}

fn extract_mcp_command(val: &Value) -> Option<&str> {
    match val.get("command")? {
        Value::String(s) => Some(s.as_str()),
        Value::Array(arr) => arr.first().and_then(Value::as_str),
        Value::Object(obj) => obj.get("path").and_then(Value::as_str),
        _ => None,
    }
}

fn classify_hook_spec_change(
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    reasons: &mut Vec<String>,
) -> bool {
    let mut matched = false;
    let after_timeout = after.get("timeout").and_then(Value::as_u64);
    let before_timeout = before.get("timeout").and_then(Value::as_u64);
    if let Some(target_timeout) = after_timeout
        && target_timeout >= HOOK_TIMEOUT_SECONDS
        && before_timeout.is_none_or(|t| t < target_timeout)
    {
        push_unique(
            reasons,
            format!(
                "Raise Agent Chat hook timeout to {HOOK_TIMEOUT_SECONDS}s so harnesses don't cut off 30s approval waits"
            ),
        );
        matched = true;
    }
    let before_cmd = before.get("command").and_then(Value::as_str);
    let after_cmd = after.get("command").and_then(Value::as_str);
    if before_cmd.is_some() && after_cmd.is_some() && before_cmd != after_cmd {
        push_unique(reasons, "Update Agent Chat command path in harness configs");
        matched = true;
    }
    matched
}

fn classify_delta(harness: &str, delta: &DeltaDto, brand: &Brand, reasons: &mut Vec<String>) {
    let op = delta.op.to_ascii_lowercase();
    let kp = delta.key_path.as_str();

    if kp == "hooks (legacy)" && op == "remove" {
        push_unique(reasons, "Clean up legacy Agent Chat hook entries");
        return;
    }

    // Claude / Codex per-event hooks (`hooks.<Event>`).
    if kp.starts_with("hooks.") {
        if op == "add" {
            push_unique(
                reasons,
                "Add Agent Chat lifecycle hooks for live approvals and wakeups",
            );
            return;
        }
        if op == "update"
            && let (Some(before_spec), Some(after_spec)) = (
                delta.before.as_ref().and_then(first_hook_spec),
                delta.after.as_ref().and_then(first_hook_spec),
            )
            && classify_hook_spec_change(before_spec, after_spec, reasons)
        {
            return;
        }
        push_unique(reasons, "Update Agent Chat hook configuration");
        return;
    }

    // Antigravity owner-keyed hooks (`agentchat` / `<brand.slug>`).
    if harness == "agy" && (kp == brand.slug || kp == "agentchat") {
        if op == "add" {
            push_unique(
                reasons,
                "Add Agent Chat lifecycle hooks for live approvals and wakeups",
            );
            return;
        }
        if op == "update"
            && let (Some(Value::Object(before_map)), Some(Value::Object(after_map))) =
                (delta.before.as_ref(), delta.after.as_ref())
        {
            let mut matched_any = false;
            for (event_name, after_ev) in after_map {
                let Some(before_ev) = before_map.get(event_name) else {
                    push_unique(
                        reasons,
                        "Add Agent Chat lifecycle hooks for live approvals and wakeups",
                    );
                    matched_any = true;
                    continue;
                };
                if before_ev == after_ev {
                    continue;
                }
                if let (Some(before_spec), Some(after_spec)) =
                    (first_hook_spec(before_ev), first_hook_spec(after_ev))
                    && classify_hook_spec_change(before_spec, after_spec, reasons)
                {
                    matched_any = true;
                }
            }
            if matched_any {
                return;
            }
        }
        push_unique(reasons, "Update Agent Chat hook configuration");
        return;
    }

    // MCP server entries across harnesses (`mcpServers.*`, `mcp.*`, `mcp_servers.*`, `context_servers.*`).
    let is_mcp = kp.starts_with("mcpServers.")
        || kp.starts_with("mcp.")
        || kp.starts_with("mcp_servers.")
        || kp.starts_with("context_servers.");
    if is_mcp {
        if op == "add" {
            push_unique(
                reasons,
                "Add Agent Chat MCP server entry in harness configs",
            );
            return;
        }
        if op == "update"
            && let (Some(before_val), Some(after_val)) =
                (delta.before.as_ref(), delta.after.as_ref())
        {
            let mut matched = false;
            if harness == "opencode" {
                let after_timeout = after_val.get("timeout").and_then(Value::as_u64);
                let before_timeout = before_val.get("timeout").and_then(Value::as_u64);
                if let Some(target_ms) = after_timeout
                    && target_ms >= OPENCODE_MCP_TIMEOUT_MS
                    && before_timeout.is_none_or(|t| t < target_ms)
                {
                    push_unique(
                        reasons,
                        format!(
                            "Raise OpenCode MCP timeout to {}s so 25s asks don't time out",
                            OPENCODE_MCP_TIMEOUT_MS / 1_000
                        ),
                    );
                    matched = true;
                }
            }
            let before_cmd = extract_mcp_command(before_val);
            let after_cmd = extract_mcp_command(after_val);
            if before_cmd.is_some() && after_cmd.is_some() && before_cmd != after_cmd {
                push_unique(reasons, "Update Agent Chat command path in harness configs");
                matched = true;
            }
            if harness == "agy"
                && (before_val.get("timeoutSeconds") != after_val.get("timeoutSeconds")
                    || before_val.get("tools") != after_val.get("tools")
                    || before_val.get("args") != after_val.get("args"))
            {
                push_unique(
                    reasons,
                    "Update Antigravity background listen settings for Agent Chat",
                );
                matched = true;
            } else if before_val.get("args") != after_val.get("args") {
                push_unique(
                    reasons,
                    "Update Agent Chat MCP arguments in harness configs",
                );
                matched = true;
            }
            if matched {
                return;
            }
        }
        push_unique(reasons, "Update Agent Chat MCP server configuration");
        return;
    }

    if kp == "hooks" {
        push_unique(reasons, "Update Agent Chat hook configuration");
    } else if kp.contains("mcp") || kp.contains("context_servers") {
        push_unique(reasons, "Update Agent Chat MCP server configuration");
    } else {
        push_unique(reasons, "Update Agent Chat harness configuration");
    }
}

/// Derives concise, deduplicated plain-English summaries explaining what planned client config
/// edits will change and why, without ever exposing raw JSON or secret values.
fn derive_change_reasons(edits: &[&PlannedEditDto], brand: &Brand) -> Vec<String> {
    let mut reasons = Vec::new();
    for edit in edits {
        if edit.deltas.is_empty() {
            push_unique(&mut reasons, "Update Agent Chat harness configuration");
            continue;
        }
        for delta in &edit.deltas {
            classify_delta(&edit.harness, delta, brand, &mut reasons);
        }
    }
    reasons
}

/// Detects whether Claude Code's MCP config currently opts in to `--claude-channel`.
///
/// Uses the CLI's JSONC/BOM-tolerant parser and checks ALL canonical and legacy MCP server keys
/// (`brand.product_name` = `"agent-chat"`, `brand.slug` = `"agentchat"`, plus explicit fallbacks)
/// matching `apps/cli/src/clients.rs` (`fable-01`, `astra-16`, `carbon-03`).
fn detect_claude_channel_opt_in(clients: &[ClientEntryDto], brand: &Brand) -> bool {
    let Some(claude) = clients
        .iter()
        .find(|c| c.id == "claude" && c.configured && !c.disabled)
    else {
        return false;
    };
    if claude.claude_channel {
        return true;
    }
    let candidate_keys = [brand.product_name, brand.slug, "agent-chat", "agentchat"];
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
        let Ok(doc) = crate::jsonc::parse_jsonc_value(&raw) else {
            continue;
        };
        let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) else {
            continue;
        };
        for key in candidate_keys {
            let has_flag = servers
                .get(key)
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
    }
    false
}

/// Runs a strictly read-only client drift check via `<new_cli> clients list --json` and
/// `<new_cli> clients plan --enable <configured> [--claude-channel] --json`.
///
/// Returns the summary (including plain-English `change_reasons`) plus an optional
/// [`PendingClientPlan`] when at least one writable edit is available.
pub(crate) async fn inspect_client_drift(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    strict_errors: bool,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
) -> Result<(ConfigDriftSummary, Option<PendingClientPlan>), CliError> {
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
        if strict_errors {
            return Err(CliError::Io(format!(
                "updated CLI failed to list client harnesses: {}",
                list_out.stderr.trim()
            )));
        }
        return Ok((ConfigDriftSummary::default(), None));
    }

    let parsed: ClientsListDto = match serde_json::from_str(&list_out.stdout) {
        Ok(p) => p,
        Err(e) => {
            if strict_errors {
                return Err(CliError::Io(format!("parse `clients list --json`: {e}")));
            }
            notes.push(format!("Skipped client drift check ({e})."));
            return Ok((ConfigDriftSummary::default(), None));
        }
    };

    let preserve_claude_channel = detect_claude_channel_opt_in(&parsed.clients, brand);
    let configured_ids: Vec<String> = parsed
        .clients
        .into_iter()
        .filter(|c| c.configured && !c.disabled)
        .map(|c| c.id)
        .collect();

    if configured_ids.is_empty() {
        if strict_errors {
            notes.push("No client harnesses are configured yet; skipped `--apply-clients`.".into());
        }
        return Ok((
            ConfigDriftSummary {
                checked: true,
                drifted_clients: Vec::new(),
                planned_edits: 0,
                claude_channel_preserved: false,
                apply_command: None,
                change_reasons: Vec::new(),
            },
            None,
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
        if strict_errors {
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
        return Ok((ConfigDriftSummary::default(), None));
    }

    let plan_doc: ClientPlanDto = match serde_json::from_str(&plan_out.stdout) {
        Ok(doc) => doc,
        Err(e) => {
            if strict_errors {
                return Err(CliError::Io(format!("parse `clients plan --json`: {e}")));
            }
            notes.push(format!("Skipped client drift check ({e})."));
            return Ok((ConfigDriftSummary::default(), None));
        }
    };

    let mut drifted_set = BTreeSet::new();
    let mut blocked_harnesses = BTreeSet::new();
    let mut active_edits: Vec<&PlannedEditDto> = Vec::new();
    for edit in &plan_doc.edits {
        let is_blocked = edit.blocked.is_some() || edit.action.eq_ignore_ascii_case("blocked");
        if is_blocked {
            if !edit.harness.is_empty() {
                blocked_harnesses.insert(edit.harness.clone());
            }
            continue;
        }
        let is_real_change = edit.before_sha256 != edit.after_sha256
            || !edit.deltas.is_empty()
            || matches!(
                edit.action.to_ascii_lowercase().as_str(),
                "create" | "delete" | "update"
            );
        if is_real_change {
            active_edits.push(edit);
            if !edit.harness.is_empty() {
                drifted_set.insert(edit.harness.clone());
            }
        }
    }
    if !blocked_harnesses.is_empty() {
        let skipped: Vec<String> = blocked_harnesses.iter().cloned().collect();
        notes.push(format!(
            "Skipped read-only/blocked client harness config(s): {}.",
            skipped.join(", ")
        ));
    }
    let planned_edits = active_edits.len();
    let drifted_clients: Vec<String> = drifted_set.into_iter().collect();
    let change_reasons = derive_change_reasons(&active_edits, brand);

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
        change_reasons,
    };

    if planned_edits == 0 {
        return Ok((summary, None));
    }

    let needs_replan = plan_doc.has_blocked || !blocked_harnesses.is_empty();
    let writable_ids: Vec<String> = configured_ids
        .into_iter()
        .filter(|id| !blocked_harnesses.contains(id))
        .collect();
    if needs_replan && writable_ids.is_empty() {
        return Ok((summary, None));
    }

    let pending = PendingClientPlan {
        bin_dir: bin_dir.to_path_buf(),
        plan_json: (!needs_replan).then_some(plan_out.stdout),
        writable_ids,
        preserve_claude_channel,
    };
    Ok((summary, Some(pending)))
}

/// Applies a previously planned client config update via `<new_cli> clients apply --plan-stdin --yes --json`,
/// preserving symlinks, creating backups, and enforcing SHA-256 compare-and-swap.
pub(crate) async fn apply_pending_client_plan(
    pending: &PendingClientPlan,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
) -> Result<bool, CliError> {
    let new_cli = pending
        .bin_dir
        .join(format!("{}{}", brand.bin_cli, platform.exe_suffix));
    let new_cli_str = new_cli.to_string_lossy().into_owned();

    // If the initial plan included any read-only/blocked harness (e.g. OpenClaw), re-plan ONLY
    // writable harnesses so `clients apply --plan-stdin --yes` succeeds without aborting (`astra-16`).
    let plan_stdin_json = if let Some(json) = &pending.plan_json {
        json.clone()
    } else {
        if pending.writable_ids.is_empty() {
            return Ok(false);
        }
        let writable_joined = pending.writable_ids.join(",");
        let mut writable_args: Vec<&str> = vec!["clients", "plan", "--enable", &writable_joined];
        if pending.preserve_claude_channel && pending.writable_ids.iter().any(|id| id == "claude") {
            writable_args.push("--claude-channel");
        }
        writable_args.push("--json");
        let filtered_out = runner
            .run(&new_cli_str, &writable_args, None, SUBPROCESS_TIMEOUT)
            .await;
        if !filtered_out.available || !filtered_out.success {
            return Err(CliError::Io(format!(
                "`{} {}` failed: {}",
                brand.bin_cli,
                writable_args.join(" "),
                filtered_out.stderr.trim()
            )));
        }
        filtered_out.stdout
    };

    let apply_out = runner
        .run(
            &new_cli_str,
            &["clients", "apply", "--plan-stdin", "--yes", "--json"],
            Some(plan_stdin_json.as_bytes()),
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

    Ok(true)
}

/// Runs read-only drift inspection and, if `apply_clients == true`, applies writable edits right
/// away. When `apply_clients == false`, returns any [`PendingClientPlan`] so an interactive TTY
/// caller can prompt inline and apply the exact planned JSON via compare-and-swap.
pub(crate) async fn resolve_client_drift(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    apply_clients: bool,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
) -> Result<(ConfigDriftSummary, bool, Option<PendingClientPlan>), CliError> {
    let (summary, pending) =
        inspect_client_drift(bin_dir, platform, brand, apply_clients, notes, runner).await?;

    if !apply_clients {
        return Ok((summary, false, pending));
    }
    let Some(pending) = pending else {
        if summary.checked
            && summary.planned_edits == 0
            && !notes
                .iter()
                .any(|n| n.contains("No client harnesses are configured"))
        {
            notes.push("Configured client harnesses are already up to date.".into());
        }
        return Ok((summary, false, None));
    };

    let applied = apply_pending_client_plan(&pending, platform, brand, runner).await?;
    Ok((summary, applied, None))
}
