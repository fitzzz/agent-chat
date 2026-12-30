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

use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use agentchat_policy::attach::is_attachment_view_path;
use agentchat_policy::confine::reasons::human_turn_reason;
use agentchat_policy::confine::{
    ConfineCapability, ConfinePhase, ConfineScope, ConfineVerdict, HarnessKind, ReadScope,
    evaluate_tool_with_scope, is_external_read_protected_path, is_harness_spill_read_path,
    is_read_tool, is_self_protected_path, tool_paths,
};
use serde::Deserialize;
use serde_json::{Value, json};

/// Maximum bytes read from a single confine marker file (64 KiB).
const MAX_MARKER_BYTES: u64 = 64 * 1024;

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
    #[serde(default)]
    started_in_human_turn: bool,
}

fn under(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

fn hook_cwd(payload: &Value) -> Option<PathBuf> {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
}

/// Resolves an absolute path by canonicalizing it directly when it exists, or canonicalizing its
/// nearest existing ancestor and appending normalized tail components (rejecting `..` or dangling
/// symlinks in the tail).
fn resolve_canonical_abs(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut cur = path;
    let mut tail = Vec::new();
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(cur) {
            // A symlink whose target failed to canonicalize is dangling or a loop: fail closed.
            if meta.file_type().is_symlink() {
                return None;
            }
            let mut resolved = std::fs::canonicalize(cur).ok()?;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return Some(resolved);
        }
        let parent = cur.parent()?;
        if parent == cur {
            return None;
        }
        let name = cur.file_name()?;
        // Reject parent-dir traversals in non-existent tails.
        let mut comp_iter = Path::new(name).components();
        match (comp_iter.next(), comp_iter.next()) {
            (Some(Component::Normal(s)), None) => tail.push(s.to_os_string()),
            _ => return None,
        }
        cur = parent;
    }
}

/// Resolves a raw tool path against `cwd`, rejecting shell expansions, NUL bytes, unresolved
/// relative paths, parent-dir escapes, and symlink escapes.
fn resolve_tool_path(raw: &str, cwd: Option<&Path>) -> Option<PathBuf> {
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
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        let base = cwd?;
        base.join(p)
    };
    // Reject any `..` components if canonicalize cannot resolve the existing target.
    if std::fs::canonicalize(&candidate).is_ok() {
        return std::fs::canonicalize(&candidate).ok();
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    resolve_canonical_abs(&candidate)
}

fn canonical_roots(marker: &MarkerFile) -> Vec<PathBuf> {
    [marker.repo_root.as_deref(), marker.cwd.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|raw| resolve_canonical_abs(Path::new(raw)))
        .collect()
}

/// Offline workspace check used only when the daemon is down (no `RepoReader` available).
fn resolved_inside(raw: &str, cwd: Option<&Path>, roots: &[PathBuf]) -> bool {
    if is_self_protected_path(raw) {
        return false;
    }
    let Some(resolved) = resolve_tool_path(raw, cwd) else {
        return false;
    };
    let resolved_str = resolved.to_string_lossy();
    if is_self_protected_path(&resolved_str) {
        return false;
    }
    roots.iter().any(|r| under(&resolved, r))
}

fn offline_read_allowed(
    raw: &str,
    cwd: Option<&Path>,
    roots: &[PathBuf],
    restrict_to_workspace: bool,
) -> bool {
    if is_attachment_view_path(raw) {
        return false;
    }
    let Some(resolved) = resolve_tool_path(raw, cwd) else {
        return false;
    };
    let resolved_str = resolved.to_string_lossy();
    if is_attachment_view_path(&resolved_str) {
        return false;
    }
    if is_harness_spill_read_path(&resolved_str) {
        return true;
    }
    if !is_self_protected_path(raw)
        && !is_self_protected_path(&resolved_str)
        && roots.iter().any(|r| under(&resolved, r))
    {
        return true;
    }
    if restrict_to_workspace {
        return false;
    }
    !is_self_protected_path(raw)
        && !is_self_protected_path(&resolved_str)
        && !is_external_read_protected_path(raw)
        && !is_external_read_protected_path(&resolved_str)
}

enum MarkerReadOutcome {
    Parsed(MarkerFile),
    Vanished,
    CorruptOrUnreadable,
}

fn read_marker_file(path: &Path) -> MarkerReadOutcome {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return MarkerReadOutcome::Vanished,
        Err(_) => return MarkerReadOutcome::CorruptOrUnreadable,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_MARKER_BYTES
    {
        return MarkerReadOutcome::CorruptOrUnreadable;
    }
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return MarkerReadOutcome::Vanished,
        Err(_) => return MarkerReadOutcome::CorruptOrUnreadable,
    };
    let mut raw = Vec::new();
    if file
        .take(MAX_MARKER_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        return MarkerReadOutcome::CorruptOrUnreadable;
    }
    if raw.len() as u64 > MAX_MARKER_BYTES {
        return MarkerReadOutcome::CorruptOrUnreadable;
    }
    match serde_json::from_slice::<MarkerFile>(&raw) {
        Ok(marker) => MarkerReadOutcome::Parsed(marker),
        Err(_) => MarkerReadOutcome::CorruptOrUnreadable,
    }
}

enum DirScan {
    Missing,
    Entries(Vec<PathBuf>),
    Unreadable,
}

fn list_marker_json_files(dir: &Path) -> DirScan {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DirScan::Missing,
        Err(_) => return DirScan::Unreadable,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return DirScan::Unreadable;
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DirScan::Missing,
        Err(_) => return DirScan::Unreadable,
    };
    let mut out = Vec::new();
    for entry in read_dir {
        let Ok(entry) = entry else {
            return DirScan::Unreadable;
        };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(path);
        }
    }
    DirScan::Entries(out)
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
    let raw_cwd = hook_cwd(payload);
    let cwd = raw_cwd
        .as_deref()
        .and_then(resolve_canonical_abs)
        .or(raw_cwd);
    for dir in dirs {
        let paths = match list_marker_json_files(dir) {
            DirScan::Missing => continue,
            DirScan::Unreadable => return Some(DAEMON_UNREACHABLE_REASON),
            DirScan::Entries(p) => p,
        };
        for path in paths {
            let marker = match read_marker_file(&path) {
                MarkerReadOutcome::Parsed(m) => m,
                MarkerReadOutcome::Vanished => continue,
                MarkerReadOutcome::CorruptOrUnreadable => return Some(DAEMON_UNREACHABLE_REASON),
            };
            if marker.expires_at <= now_ms {
                continue;
            }
            let roots = canonical_roots(&marker);
            let covers = roots.is_empty()
                || cwd
                    .as_ref()
                    .is_none_or(|c| roots.iter().any(|r| under(c, r) || under(r, c)));
            if !covers {
                continue;
            }
            let effective_roots: Vec<PathBuf> = if roots.is_empty() {
                cwd.iter().cloned().collect()
            } else {
                roots
            };
            let read_scope = if marker.restrict_reads_to_workspace {
                ReadScope::WorkspaceOnly
            } else {
                ReadScope::HarnessWithFences
            };
            let is_read = is_read_tool(marker.harness, tool_name);
            let restrict_reads = marker.capability == ConfineCapability::ReadOnly
                || read_scope == ReadScope::WorkspaceOnly;
            let path_ok = if is_read {
                tool_paths(tool_input).iter().all(|p| {
                    offline_read_allowed(p, cwd.as_deref(), &effective_roots, restrict_reads)
                })
            } else {
                tool_paths(tool_input)
                    .iter()
                    .all(|p| resolved_inside(p, cwd.as_deref(), &effective_roots))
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
            match verdict {
                ConfineVerdict::Allow => {}
                // Same wording as the daemon: the user opened this content in their own turn and
                // needs to know when the fence lifts.
                ConfineVerdict::HardDeny(reason) if marker.started_in_human_turn => {
                    return Some(human_turn_reason(reason));
                }
                ConfineVerdict::HardDeny(_) | ConfineVerdict::NeedsOwnerApproval(_) => {
                    return Some(DAEMON_UNREACHABLE_REASON);
                }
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
    let resolved_cwd = cwd.and_then(resolve_canonical_abs);
    let effective_cwd = resolved_cwd.as_deref().or(cwd);
    for dir in dirs {
        let paths = match list_marker_json_files(dir) {
            DirScan::Missing => continue,
            DirScan::Unreadable => return Some(MALFORMED_PAYLOAD_REASON),
            DirScan::Entries(p) => p,
        };
        for path in paths {
            let marker = match read_marker_file(&path) {
                MarkerReadOutcome::Parsed(m) => m,
                MarkerReadOutcome::Vanished => continue,
                MarkerReadOutcome::CorruptOrUnreadable => return Some(MALFORMED_PAYLOAD_REASON),
            };
            if marker.expires_at <= now_ms {
                continue;
            }
            let roots = canonical_roots(&marker);
            let covers = roots.is_empty()
                || effective_cwd.is_none_or(|c| roots.iter().any(|r| under(c, r) || under(r, c)));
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

    #[test]
    fn offline_markers_block_symlink_escapes_and_oversized_or_non_regular_markers() {
        let base =
            std::env::temp_dir().join(format!("agentchat-hookwire-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let marker_dir = base.join("confine");
        let repo = base.join("repo");
        let outside = base.join("outside");
        std::fs::create_dir_all(&marker_dir).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

        std::fs::write(
            marker_dir.join("turn.json"),
            json!({
                "endpoint": "ep",
                "harness": "claude",
                "phase": "answering",
                "capability": "workspace_actions",
                "restrict_reads_to_workspace": true,
                "repo_root": repo.to_string_lossy(),
                "cwd": repo.to_string_lossy(),
                "expires_at": 5_000
            })
            .to_string(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, repo.join("escape")).unwrap();
            let inside_payload = json!({"cwd": repo.to_string_lossy()});
            // Relative path through symlink to existing outside file -> blocked for Read and Write.
            assert_eq!(
                marker_denies(
                    std::slice::from_ref(&marker_dir),
                    "Read",
                    &json!({"file_path": "escape/secret.txt"}),
                    &inside_payload,
                    1_000
                ),
                Some(DAEMON_UNREACHABLE_REASON)
            );
            assert_eq!(
                marker_denies(
                    std::slice::from_ref(&marker_dir),
                    "Write",
                    &json!({"file_path": "escape/new_file.txt"}),
                    &inside_payload,
                    1_000
                ),
                Some(DAEMON_UNREACHABLE_REASON)
            );
        }

        // Oversized marker (> 64 KiB) fails closed.
        std::fs::write(marker_dir.join("huge.json"), vec![b' '; 70 * 1024]).unwrap();
        assert_eq!(
            marker_denies(
                std::slice::from_ref(&marker_dir),
                "Read",
                &json!({"file_path": "inside.txt"}),
                &json!({"cwd": repo.to_string_lossy()}),
                1_000
            ),
            Some(DAEMON_UNREACHABLE_REASON)
        );
        assert_eq!(
            malformed_stdin_denies(std::slice::from_ref(&marker_dir), Some(&repo), 1_000),
            Some(MALFORMED_PAYLOAD_REASON)
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn offline_denials_explain_a_turn_the_user_opened() {
        use agentchat_policy::confine::reasons;
        let dir =
            std::env::temp_dir().join(format!("agentchat-human-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut marker = json!({
            "endpoint": "ep", "harness": "claude", "phase": "answering",
            "capability": "workspace_actions", "repo_root": "/work/repo", "cwd": "/work/repo",
            "ticket": "tk_01ARZ3NDEKTSV4RRFFQ69G5FAV", "expires_at": 5_000
        });
        let deny = |marker: &Value| {
            std::fs::write(dir.join("a.json"), marker.to_string()).unwrap();
            marker_denies(
                std::slice::from_ref(&dir),
                "Bash",
                &json!({ "command": "agentchat hook claude UserPromptSubmit" }),
                &json!({ "cwd": "/work/repo" }),
                1_000,
            )
        };
        // A marker written by an older daemon has no flag.
        assert_eq!(deny(&marker), Some(DAEMON_UNREACHABLE_REASON));
        marker["started_in_human_turn"] = json!(true);
        assert_eq!(
            deny(&marker),
            Some(reasons::human_turn_reason(reasons::SELF_PROTECTED_COMMAND))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_read_denies_attachment_view_paths_fail_closed() {
        let base = std::env::temp_dir().join(format!(
            "agentchat-hookwire-attach-offline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let marker_dir = base.join("confine");
        let repo = base.join("repo");
        let std_view_dir = base
            .join("agent-chat")
            .join("attachments")
            .join("view")
            .join("0123456789abcdef")
            .join("at_01ARZ3NDEKTSV4RRFFQ69G5FAV");
        let custom_view_dir = base
            .join("custom-data")
            .join("attachments")
            .join("view")
            .join("fedcba9876543210")
            .join("at_01ARZ3NDEKTSV4RRFFQ69G5FAV");
        std::fs::create_dir_all(&marker_dir).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&std_view_dir).unwrap();
        std::fs::create_dir_all(&custom_view_dir).unwrap();
        let std_view_file = std_view_dir.join("00.png");
        let custom_view_file = custom_view_dir.join("01.md");
        std::fs::write(&std_view_file, b"png").unwrap();
        std::fs::write(&custom_view_file, b"# hi").unwrap();

        let roots = vec![std::fs::canonicalize(&repo).unwrap()];
        for path in [&std_view_file, &custom_view_file] {
            let p_str = path.to_string_lossy();
            assert!(
                !offline_read_allowed(&p_str, Some(&repo), &roots, false),
                "offline_read_allowed must deny {p_str} even with restrict_to_workspace=false"
            );
            assert!(
                !offline_read_allowed(&p_str, Some(&repo), &roots, true),
                "offline_read_allowed must deny {p_str} with restrict_to_workspace=true"
            );
        }

        // With a live confine marker while daemon is unreachable, Read on an attachment view fails closed.
        std::fs::write(
            marker_dir.join("turn.json"),
            json!({
                "endpoint": "ep",
                "harness": "claude",
                "phase": "answering",
                "capability": "workspace_actions",
                "restrict_reads_to_workspace": false,
                "repo_root": repo.to_string_lossy(),
                "cwd": repo.to_string_lossy(),
                "expires_at": 5_000
            })
            .to_string(),
        )
        .unwrap();
        let payload = json!({ "cwd": repo.to_string_lossy() });
        for path in [&std_view_file, &custom_view_file] {
            assert_eq!(
                marker_denies(
                    std::slice::from_ref(&marker_dir),
                    "Read",
                    &json!({ "file_path": path.to_string_lossy() }),
                    &payload,
                    1_000
                ),
                Some(DAEMON_UNREACHABLE_REASON),
                "offline marker must fail closed on attachment view {}",
                path.display()
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
