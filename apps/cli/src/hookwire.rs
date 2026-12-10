//! Exact, verified harness hook wire JSON (ICR AUTO-LIVE-001 §2.4) and the fail-closed
//! confine-marker check used when `agentchatd` cannot be reached.
//!
//! | Harness | Allow | Deny | Context | Stop |
//! | --- | --- | --- | --- | --- |
//! | `agy 1.5.27` | `{"decision":"allow"}` | `{"decision":"deny","reason":..}` | `{"injectSteps":[{"systemMessage":{"systemMessage":..}}]}` (+ `"terminationBehavior":""` on the first `PreInvocation`) | `{"decision":"continue","reason":..}` |
//! | `claude 2.1.341` / `codex 0.175.0` | `{}` | `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":..}}` | `{"hookSpecificOutput":{"hookEventName":..,"additionalContext":..}}` | `{"decision":"block","reason":..}` |
//!
//! These three harnesses ALWAYS exit `0` (`agy` fails OPEN on a non-zero exit, timeout, or bad
//! JSON). Codex rejects `permissionDecision: "allow"` / `"ask"` and `updatedInput`, so allow is
//! the empty object and every deny carries a non-empty reason.

use std::path::{Path, PathBuf};

use agentchat_policy::confine::{
    ConfineCapability, ConfinePhase, ConfineScope, ConfineVerdict, HarnessKind, ReadScope,
    evaluate_tool_with_scope, is_external_read_protected_path, is_harness_spill_read_path,
    is_read_tool, is_self_protected_path, tool_paths,
};
use serde::Deserialize;
use serde_json::{Value, json};

/// Deny reason when a live peer turn is active but the daemon is unreachable.
pub const DAEMON_UNREACHABLE_REASON: &str =
    "Agent Chat daemon unreachable while a peer turn is active";
/// Deny reason when a live peer turn is active and stdin JSON was malformed or oversized.
pub const MALFORMED_PAYLOAD_REASON: &str =
    "Agent Chat blocked unparseable hook payload while a peer turn is active";
/// Fallback deny reason (Codex rejects empty reasons).
pub const DEFAULT_DENY_REASON: &str = "Blocked by Agent Chat during a peer turn.";

/// Hook events in canonical harness spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookEvent {
    SessionStart,
    UserPromptSubmit,
    PreInvocation,
    PreToolUse,
    Stop,
    Other,
}

impl HookEvent {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "sessionstart" => Self::SessionStart,
            "userpromptsubmit" => Self::UserPromptSubmit,
            "preinvocation" => Self::PreInvocation,
            "pretooluse" => Self::PreToolUse,
            "stop" | "turnstop" => Self::Stop,
            _ => Self::Other,
        }
    }

    const fn wire_name(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::UserPromptSubmit => "UserPromptSubmit",
            Self::PreInvocation => "PreInvocation",
            Self::PreToolUse => "PreToolUse",
            Self::Stop => "Stop",
            Self::Other => "Other",
        }
    }
}

fn reason_or_default(reason: Option<&str>) -> String {
    reason
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or(DEFAULT_DENY_REASON)
        .to_string()
}

fn flag(payload: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| payload.get(*k).and_then(Value::as_bool) == Some(true))
}

/// Exact stdout JSON for a verified harness (`agy`, `claude`, `codex`) given the daemon's
/// `hook.event` decision. Always paired with exit code `0`.
#[must_use]
pub fn verified_output(
    harness: HarnessKind,
    event: HookEvent,
    response: &Value,
    payload: &Value,
) -> Value {
    let decision = response
        .get("decision")
        .and_then(Value::as_str)
        .unwrap_or("allow");
    let blocked = decision == "block";
    let reason = reason_or_default(response.get("reason").and_then(Value::as_str));
    let context = response
        .get("context")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty());
    match harness {
        HarnessKind::Agy => match event {
            HookEvent::PreToolUse if blocked => json!({ "decision": "deny", "reason": reason }),
            HookEvent::PreToolUse => json!({ "decision": "allow" }),
            HookEvent::SessionStart => match context {
                Some(ctx) => {
                    json!({ "injectSteps": [{ "systemMessage": { "systemMessage": ctx } }] })
                }
                None => json!({}),
            },
            HookEvent::PreInvocation => {
                let first = payload
                    .get("invocationNum")
                    .and_then(Value::as_u64)
                    .is_none_or(|n| n == 0);
                match context {
                    Some(ctx) if first => json!({
                        "injectSteps": [{ "systemMessage": { "systemMessage": ctx } }],
                        "terminationBehavior": "",
                    }),
                    _ => json!({}),
                }
            }
            HookEvent::Stop
                if blocked && !flag(payload, &["continuationActive", "continuation_active"]) =>
            {
                json!({ "decision": "continue", "reason": reason })
            }
            HookEvent::Stop | HookEvent::UserPromptSubmit | HookEvent::Other => json!({}),
        },
        HarnessKind::Claude | HarnessKind::Codex => match event {
            HookEvent::PreToolUse if blocked => json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }),
            HookEvent::SessionStart | HookEvent::UserPromptSubmit => match context {
                Some(ctx) => json!({
                    "hookSpecificOutput": {
                        "hookEventName": event.wire_name(),
                        "additionalContext": ctx,
                    }
                }),
                None => json!({}),
            },
            HookEvent::Stop if blocked && !flag(payload, &["stop_hook_active"]) => {
                json!({ "decision": "block", "reason": reason })
            }
            HookEvent::PreToolUse
            | HookEvent::PreInvocation
            | HookEvent::Stop
            | HookEvent::Other => json!({}),
        },
    }
}

#[derive(Debug, Deserialize)]
struct MarkerFile {
    harness: HarnessKind,
    phase: ConfinePhase,
    capability: ConfineCapability,
    #[serde(default)]
    restrict_reads_to_workspace: bool,
    #[serde(default)]
    repo_root: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    expires_at: u64,
}

fn under(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

fn hook_cwd(payload: &Value) -> Option<PathBuf> {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
}

/// Lexical workspace check used only when the daemon is down (no `RepoReader` available).
fn lexically_inside(raw: &str, roots: &[PathBuf]) -> bool {
    if is_self_protected_path(raw) || raw.contains("..") || raw.starts_with('~') {
        return false;
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        roots.iter().any(|r| under(p, r))
    } else {
        true
    }
}

fn canonical_or_raw(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('~')
        || trimmed.starts_with('$')
        || trimmed.starts_with('%')
    {
        return None;
    }
    let p = Path::new(trimmed);
    match p.canonicalize() {
        Ok(c) => Some(c.to_string_lossy().into_owned()),
        Err(_) => (!trimmed.contains("..")).then(|| trimmed.to_string()),
    }
}

fn offline_read_allowed(raw: &str, roots: &[PathBuf], restrict_to_workspace: bool) -> bool {
    if let Some(canon) = canonical_or_raw(raw)
        && is_harness_spill_read_path(&canon)
    {
        return true;
    }
    if lexically_inside(raw, roots) {
        return true;
    }
    if restrict_to_workspace {
        return false;
    }
    let Some(canon) = canonical_or_raw(raw) else {
        return false;
    };
    !is_external_read_protected_path(raw) && !is_external_read_protected_path(&canon)
}

/// Fail-closed check against `<runtime>/confine/*.json` markers when `agentchatd` is
/// unreachable. Returns a deny reason when a live (non-expired) marker covers this hook's
/// working directory and the tool would not be allowed under that turn's capability.
#[must_use]
pub fn marker_denies(
    dirs: &[PathBuf],
    tool_name: &str,
    tool_input: &Value,
    payload: &Value,
    now_ms: u64,
) -> Option<&'static str> {
    let cwd = hook_cwd(payload);
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else {
                continue;
            };
            let Ok(marker) = serde_json::from_slice::<MarkerFile>(&raw) else {
                // Unreadable marker: fail closed for anything but plain reads.
                return Some(DAEMON_UNREACHABLE_REASON);
            };
            if marker.expires_at <= now_ms {
                continue;
            }
            let roots: Vec<PathBuf> = [marker.repo_root.as_deref(), marker.cwd.as_deref()]
                .into_iter()
                .flatten()
                .map(PathBuf::from)
                .collect();
            let covers = roots.is_empty()
                || cwd
                    .as_ref()
                    .is_none_or(|c| roots.iter().any(|r| under(c, r) || under(r, c)));
            if !covers {
                continue;
            }
            let read_scope = if marker.restrict_reads_to_workspace {
                ReadScope::WorkspaceOnly
            } else {
                ReadScope::HarnessWithFences
            };
            let is_read = is_read_tool(marker.harness, tool_name);
            let restrict_reads = marker.capability == ConfineCapability::ReadOnly
                || read_scope == ReadScope::WorkspaceOnly;
            let path_ok = if is_read {
                tool_paths(tool_input)
                    .iter()
                    .all(|p| offline_read_allowed(p, &roots, restrict_reads))
            } else {
                tool_paths(tool_input)
                    .iter()
                    .all(|p| lexically_inside(p, &roots))
            };
            let verdict = evaluate_tool_with_scope(
                ConfineScope {
                    harness: marker.harness,
                    phase: marker.phase,
                    capability: marker.capability,
                    read_scope,
                },
                tool_name,
                tool_input,
                false,
                path_ok,
            );
            if verdict != ConfineVerdict::Allow {
                return Some(DAEMON_UNREACHABLE_REASON);
            }
        }
    }
    None
}

/// Fail-closed check used when a verified harness sends malformed or oversized stdin JSON.
/// Returns `Some(MALFORMED_PAYLOAD_REASON)` if any live (non-expired) confine marker covers `cwd`
/// (or is unreadable), so an active confined turn can never be bypassed with garbage stdin.
#[must_use]
pub fn malformed_stdin_denies(
    dirs: &[PathBuf],
    cwd: Option<&Path>,
    now_ms: u64,
) -> Option<&'static str> {
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else {
                continue;
            };
            let Ok(marker) = serde_json::from_slice::<MarkerFile>(&raw) else {
                return Some(MALFORMED_PAYLOAD_REASON);
            };
            if marker.expires_at <= now_ms {
                continue;
            }
            let roots: Vec<PathBuf> = [marker.repo_root.as_deref(), marker.cwd.as_deref()]
                .into_iter()
                .flatten()
                .map(PathBuf::from)
                .collect();
            let covers = roots.is_empty()
                || cwd.is_none_or(|c| roots.iter().any(|r| under(c, r) || under(r, c)));
            if covers {
                return Some(MALFORMED_PAYLOAD_REASON);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(reason: &str) -> Value {
        json!({ "decision": "block", "reason": reason })
    }

    #[test]
    fn agy_wire_shapes_match_1_5_27() {
        let agy = HarnessKind::Agy;
        assert_eq!(
            verified_output(
                agy,
                HookEvent::PreToolUse,
                &json!({"decision": "allow"}),
                &json!({})
            ),
            json!({"decision": "allow"})
        );
        assert_eq!(
            verified_output(agy, HookEvent::PreToolUse, &block("no"), &json!({})),
            json!({"decision": "deny", "reason": "no"})
        );
        assert_eq!(
            verified_output(agy, HookEvent::PreToolUse, &block(""), &json!({}))["reason"],
            DEFAULT_DENY_REASON
        );
        let ctx = json!({"decision": "allow", "context": "[agent-chat] question"});
        assert_eq!(
            verified_output(agy, HookEvent::SessionStart, &ctx, &json!({})),
            json!({"injectSteps": [{"systemMessage": {"systemMessage": "[agent-chat] question"}}]})
        );
        assert_eq!(
            verified_output(
                agy,
                HookEvent::PreInvocation,
                &ctx,
                &json!({"invocationNum": 0})
            ),
            json!({
                "injectSteps": [{"systemMessage": {"systemMessage": "[agent-chat] question"}}],
                "terminationBehavior": ""
            })
        );
        assert_eq!(
            verified_output(
                agy,
                HookEvent::PreInvocation,
                &ctx,
                &json!({"invocationNum": 3})
            ),
            json!({})
        );
        assert_eq!(
            verified_output(agy, HookEvent::Stop, &block("reply first"), &json!({})),
            json!({"decision": "continue", "reason": "reply first"})
        );
        assert_eq!(
            verified_output(
                agy,
                HookEvent::Stop,
                &block("reply first"),
                &json!({"continuationActive": true})
            ),
            json!({})
        );
    }

    #[test]
    fn claude_and_codex_never_emit_allow_ask_or_updated_input() {
        for h in [HarnessKind::Claude, HarnessKind::Codex] {
            let allow = verified_output(
                h,
                HookEvent::PreToolUse,
                &json!({"decision": "allow"}),
                &json!({}),
            );
            assert_eq!(allow, json!({}));
            let deny = verified_output(h, HookEvent::PreToolUse, &block(""), &json!({}));
            assert_eq!(deny["hookSpecificOutput"]["permissionDecision"], "deny");
            assert_eq!(deny["hookSpecificOutput"]["hookEventName"], "PreToolUse");
            assert_eq!(
                deny["hookSpecificOutput"]["permissionDecisionReason"],
                DEFAULT_DENY_REASON
            );
            for v in [&allow, &deny] {
                let text = v.to_string();
                assert!(!text.contains("\"allow\""));
                assert!(!text.contains("\"ask\""));
                assert!(!text.contains("updatedInput"));
            }
            let ctx = json!({"decision": "allow", "context": "hi"});
            assert_eq!(
                verified_output(h, HookEvent::UserPromptSubmit, &ctx, &json!({})),
                json!({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": "hi"}})
            );
            assert_eq!(
                verified_output(h, HookEvent::Stop, &block("reply"), &json!({})),
                json!({"decision": "block", "reason": "reply"})
            );
            assert_eq!(
                verified_output(
                    h,
                    HookEvent::Stop,
                    &block("reply"),
                    &json!({"stop_hook_active": true})
                ),
                json!({})
            );
        }
    }

    #[test]
    fn event_names_parse_across_spellings() {
        assert_eq!(HookEvent::parse("PreToolUse"), HookEvent::PreToolUse);
        assert_eq!(HookEvent::parse("pre_tool_use"), HookEvent::PreToolUse);
        assert_eq!(HookEvent::parse("PreInvocation"), HookEvent::PreInvocation);
        assert_eq!(
            HookEvent::parse("user-prompt-submit"),
            HookEvent::UserPromptSubmit
        );
        assert_eq!(HookEvent::parse("Notification"), HookEvent::Other);
    }

    #[test]
    fn markers_fail_closed_only_for_live_covered_mutations() {
        let dir = std::env::temp_dir().join(format!("agentchat-markers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write_marker = |name: &str, expires: u64, cap: &str| {
            std::fs::write(
                dir.join(name),
                json!({
                    "endpoint": "ep", "harness": "claude", "phase": "answering",
                    "capability": cap, "repo_root": "/work/repo", "cwd": "/work/repo",
                    "ticket": "tk_01ARZ3NDEKTSV4RRFFQ69G5FAV", "expires_at": expires
                })
                .to_string(),
            )
            .unwrap();
        };
        let dirs = vec![dir.clone()];
        let inside = json!({"cwd": "/work/repo"});
        let edit = json!({"file_path": "src/a.rs"});
        // No marker: daemon down never blocks the human.
        assert_eq!(marker_denies(&dirs, "Edit", &edit, &inside, 1_000), None);
        write_marker("a.json", 5_000, "read_only");
        assert_eq!(
            marker_denies(&dirs, "Edit", &edit, &inside, 1_000),
            Some(DAEMON_UNREACHABLE_REASON)
        );
        assert_eq!(
            marker_denies(&dirs, "Bash", &json!({"command": "ls"}), &inside, 1_000),
            Some(DAEMON_UNREACHABLE_REASON)
        );
        assert_eq!(
            marker_denies(
                &dirs,
                "Read",
                &json!({"file_path": "src/a.rs"}),
                &inside,
                1_000
            ),
            None
        );
        // Another workspace is unaffected; expired markers are ignored.
        assert_eq!(
            marker_denies(&dirs, "Edit", &edit, &json!({"cwd": "/elsewhere"}), 1_000),
            None
        );
        assert_eq!(marker_denies(&dirs, "Edit", &edit, &inside, 9_000), None);
        // WorkspaceActions still fences self-protected paths.
        write_marker("a.json", 5_000, "workspace_actions");
        assert_eq!(marker_denies(&dirs, "Edit", &edit, &inside, 1_000), None);
        assert_eq!(
            marker_denies(
                &dirs,
                "Write",
                &json!({"file_path": "/home/u/.claude/settings.json"}),
                &inside,
                1_000
            ),
            Some(DAEMON_UNREACHABLE_REASON)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
