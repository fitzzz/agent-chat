//! Symlink-jailed, git-tracked-only `RepoReader` backing Mode 1 packs and the Mode 2 `ApiWorker`
//! tools. Every path passes `Scanner::scan_path` (git-tracked, inside `shared_roots`, hard-deny
//! globs) AND canonical containment inside the repository root before a single byte is read.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_policy::confine::{
    is_external_read_protected_path, is_harness_spill_read_path, is_read_protected_path,
    is_self_protected_path,
};
use agentchat_ports::{AnswerError, GrepMatch, RepoFile, RepoReader};
use agentchat_protocol::{ActionPolicy, AnsweringMode, RepoPolicy};
use agentchat_scanner::{PathPolicy, Scanner};
use async_trait::async_trait;

/// Hard-denied path globs (PLAN.md §5.3) applied in addition to `RepoPolicy.extra_denied_globs`.
pub const HARD_DENIED_GLOBS: &[&str] = &[
    "**/.env*",
    "**/.ssh/**",
    "**/*.pem",
    "**/*.key",
    "**/id_*",
    "**/.aws/**",
    "**/.gnupg/**",
    "**/.kube/**",
    "**/.netrc",
    "**/.npmrc",
    "**/secrets/**",
    "**/.git/**",
    "**/agent-chat/secrets/**",
    "**/agent-chat/state/**",
    "**/agent-chat/data/**",
    "**/agent-chat/config/**",
    "**/agent-chat/run/**",
    "**/agent-chat/cache/**",
    "**/agent-chat/grokbot/**",
    "**/agent-chat/profiles/**",
];

/// Largest single file the reader will open (bytes).
pub const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Default shared per-job byte budget across all `read` and `grep` operations on one reader.
pub const DEFAULT_MAX_JOB_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Largest `list_files` result.
pub const MAX_LISTED_FILES: usize = 2_000;
/// Hard ceiling on `grep` matches regardless of the caller's request.
pub const MAX_GREP_MATCHES: usize = 200;
const MAX_EXCERPT_CHARS: usize = 240;

/// Source of the git-tracked file set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrackedFiles {
    /// Runs `git ls-files -z` (argv vector, never a shell) inside the repository root.
    Git,
    /// Explicit tracked set (tests, or callers that already enumerated the index).
    Listed(Vec<String>),
}

/// Validates a peer/model-supplied relative path *lexically* (before touching the filesystem).
pub fn normalize_rel_path(raw: &str) -> Result<String, AnswerError> {
    let deny = |why: &str| Err(AnswerError::PathDenied(format!("{why}: {raw}")));
    if raw.is_empty() {
        return deny("empty path");
    }
    if raw.contains('\0') {
        return deny("NUL byte in path");
    }
    if raw.contains('\\') {
        return deny("backslash / UNC paths are not accepted");
    }
    if raw.starts_with('/') {
        return deny("absolute path");
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return deny("drive-qualified path");
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => {
                let Some(part) = part.to_str() else {
                    return deny("non UTF-8 path");
                };
                parts.push(part.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir => return deny("parent traversal"),
            Component::RootDir | Component::Prefix(_) => return deny("rooted path"),
        }
    }
    if parts.is_empty() {
        return deny("empty path");
    }
    Ok(parts.join("/"))
}

fn fail_closed_policy() -> RepoPolicy {
    RepoPolicy {
        max_mode: Some(AnsweringMode::AskMeFirst),
        disable_auto_answer: true,
        extra_denied_globs: vec!["**".to_string()],
        max_action_policy: Some(ActionPolicy::AskBeforeActions),
        disable_attachments: true,
        max_attachment_bytes: Some(0),
        max_attachment_outbound_policy: Some(
            agentchat_protocol::AttachmentOutboundPolicy::Disabled,
        ),
    }
}

/// Strictly parses `.agentchat/policy.toml` using a real TOML parser.
///
/// Supports top-level `max_mode`, `disable_auto_answer`, and `extra_denied_globs` (preserving
/// comma-bearing brace globs like `**/*.{pem,key}`). Rejects malformed TOML, unexpected tables,
/// wrong value types, or unknown `max_mode` strings so callers fail closed under Law L8.
pub fn parse_repo_policy_strict(text: &str) -> Result<RepoPolicy, AnswerError> {
    let table: toml::Table = toml::from_str(text)
        .map_err(|e| AnswerError::PathDenied(format!("malformed .agentchat/policy.toml: {e}")))?;
    let mut policy = RepoPolicy::default();
    for (key, value) in table {
        match key.as_str() {
            "max_mode" => {
                let Some(raw) = value.as_str() else {
                    return Err(AnswerError::PathDenied(
                        "invalid .agentchat/policy.toml: `max_mode` must be a string".to_string(),
                    ));
                };
                policy.max_mode = match raw {
                    "ask_me_first" => Some(AnsweringMode::AskMeFirst),
                    "shared_context_only" => Some(AnsweringMode::SharedContextOnly),
                    "read_only_side_helper" => Some(AnsweringMode::ReadOnlySideHelper),
                    "live_read_only" => Some(AnsweringMode::LiveReadOnly),
                    other => {
                        return Err(AnswerError::PathDenied(format!(
                            "invalid .agentchat/policy.toml: unknown `max_mode` `{other}`"
                        )));
                    }
                };
            }
            "max_action_policy" => {
                let Some(raw) = value.as_str() else {
                    return Err(AnswerError::PathDenied(
                        "invalid .agentchat/policy.toml: `max_action_policy` must be a string"
                            .to_string(),
                    ));
                };
                policy.max_action_policy = match raw {
                    "ask_before_actions" => Some(ActionPolicy::AskBeforeActions),
                    "allow_own_computers" => Some(ActionPolicy::AllowOwnComputers),
                    "allow_everyone_here" => Some(ActionPolicy::AllowEveryoneHere),
                    other => {
                        return Err(AnswerError::PathDenied(format!(
                            "invalid .agentchat/policy.toml: unknown `max_action_policy` `{other}`"
                        )));
                    }
                };
            }
            "disable_auto_answer" => {
                let Some(flag) = value.as_bool() else {
                    return Err(AnswerError::PathDenied(
                        "invalid .agentchat/policy.toml: `disable_auto_answer` must be a boolean"
                            .to_string(),
                    ));
                };
                policy.disable_auto_answer = flag;
            }
            "extra_denied_globs" => {
                let Some(arr) = value.as_array() else {
                    return Err(AnswerError::PathDenied(
                        "invalid .agentchat/policy.toml: `extra_denied_globs` must be an array of strings"
                            .to_string(),
                    ));
                };
                let mut globs = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(AnswerError::PathDenied(
                            "invalid .agentchat/policy.toml: every entry in `extra_denied_globs` must be a string"
                                .to_string(),
                        ));
                    };
                    if !s.is_empty() {
                        globs.push(s.to_string());
                    }
                }
                policy.extra_denied_globs = globs;
            }
            other if value.is_table() => {
                return Err(AnswerError::PathDenied(format!(
                    "invalid .agentchat/policy.toml: unsupported table `[{other}]`"
                )));
            }
            _ => {}
        }
    }
    Ok(policy)
}

/// Parses `.agentchat/policy.toml`, failing closed (`AskMeFirst`, `disable_auto_answer = true`,
/// deny `**`) on any malformed TOML or invalid field type (Law L8).
#[must_use]
pub fn parse_repo_policy(text: &str) -> RepoPolicy {
    parse_repo_policy_strict(text).unwrap_or_else(|_| fail_closed_policy())
}

/// Strictly reads and parses `<repo_root>/.agentchat/policy.toml`.
///
/// Returns `Ok(None)` ONLY when the path genuinely does not exist (`symlink_metadata` returns
/// `NotFound`). Dangling symlinks, permission errors, and malformed TOML return
/// `Err(AnswerError::PathDenied(_))` so callers fail closed.
pub fn load_repo_policy_strict(repo_root: &Path) -> Result<Option<RepoPolicy>, AnswerError> {
    let path = repo_root.join(".agentchat").join("policy.toml");
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(AnswerError::PathDenied(format!(
                "refusing repo access: cannot inspect {}: {e}",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    let text = std::fs::read_to_string(&path).map_err(|e| {
        AnswerError::PathDenied(format!(
            "refusing repo access: unreadable {}: {e}",
            path.display()
        ))
    })?;
    parse_repo_policy_strict(&text).map(Some)
}

/// Reads `<repo_root>/.agentchat/policy.toml` if present, failing closed if unreadable or
/// malformed.
#[must_use]
pub fn load_repo_policy(repo_root: &Path) -> Option<RepoPolicy> {
    match load_repo_policy_strict(repo_root) {
        Ok(policy) => policy,
        Err(_) => Some(fail_closed_policy()),
    }
}

#[derive(Debug)]
struct FsRepoInner {
    root: PathBuf,
    tracked: BTreeSet<String>,
    /// Tracked paths whose index or working-tree contents differ from `HEAD` when opened.
    dirty: BTreeSet<String>,
    fence: Scanner,
    commit: String,
    max_job_bytes: u64,
    bytes_read: AtomicU64,
}

impl FsRepoInner {
    /// Full gate: lexical normalization, git-tracked + shared-root + deny-glob fence, canonical
    /// containment (rejects symlinks escaping the root or bypassing the fence), direct handle
    /// open, and handle metadata check (regular file `<= MAX_FILE_BYTES`).
    fn open_checked(
        &self,
        raw: &str,
    ) -> Result<(String, PathBuf, std::fs::File, u64), AnswerError> {
        let rel = normalize_rel_path(raw)?;
        let tracked = self.tracked.contains(&rel);
        self.fence
            .scan_path(&rel, tracked)
            .map_err(AnswerError::PathDenied)?;
        let joined = self.root.join(&rel);
        let canonical = joined
            .canonicalize()
            .map_err(|_| AnswerError::PathDenied(format!("unreadable path: {rel}")))?;
        let Ok(stripped) = canonical.strip_prefix(&self.root) else {
            return Err(AnswerError::PathDenied(format!(
                "path escapes repository root via symlink: {rel}"
            )));
        };
        // Re-check the canonical target against git-tracked + shared_roots + deny_globs so an
        // intra-repo symlink cannot point to `.env*`, untracked files, or outside `shared_roots`.
        let mut target_parts = Vec::new();
        for comp in stripped.components() {
            match comp {
                Component::Normal(part) => {
                    let Some(s) = part.to_str() else {
                        return Err(AnswerError::PathDenied(format!(
                            "non UTF-8 canonical path: {rel}"
                        )));
                    };
                    target_parts.push(s);
                }
                _ => {
                    return Err(AnswerError::PathDenied(format!(
                        "invalid canonical path: {rel}"
                    )));
                }
            }
        }
        let target_rel = normalize_rel_path(&target_parts.join("/"))?;
        if target_rel != rel {
            let target_tracked = self.tracked.contains(&target_rel);
            self.fence
                .scan_path(&target_rel, target_tracked)
                .map_err(|why| {
                    AnswerError::PathDenied(format!(
                        "symlink target denied ({rel} -> {target_rel}): {why}"
                    ))
                })?;
        }
        // Open the handle directly and verify handle metadata to prevent path-based TOCTOU swaps.
        let file = std::fs::File::open(&canonical)
            .map_err(|_| AnswerError::PathDenied(format!("unreadable path: {rel}")))?;
        let meta = file
            .metadata()
            .map_err(|_| AnswerError::PathDenied(format!("unreadable path: {rel}")))?;
        if !meta.is_file() {
            return Err(AnswerError::PathDenied(format!(
                "not a regular file: {rel}"
            )));
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(AnswerError::PathDenied(format!("file too large: {rel}")));
        }
        Ok((rel, canonical, file, meta.len()))
    }

    fn canonicalize_candidate(&self, raw: &str) -> Option<PathBuf> {
        let raw = raw.trim();
        if raw.is_empty()
            || raw.contains('\0')
            || raw.starts_with('~')
            || raw.starts_with('$')
            || raw.starts_with('%')
        {
            return None;
        }
        let candidate = {
            let p = Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                self.root.join(p)
            }
        };
        // Canonicalize the deepest existing ancestor (resolving symlinks), then re-append the
        // not-yet-existing tail, which may not contain `..` or rooted components.
        let mut existing = candidate.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let canonical_base = loop {
            match existing.canonicalize() {
                Ok(c) => break c,
                Err(_) => {
                    let name = existing.file_name()?;
                    tail.push(name.to_os_string());
                    existing = existing.parent()?;
                }
            }
        };
        if tail.iter().any(|t| t == ".." || t == "." || t.is_empty()) {
            return None;
        }
        let mut full = canonical_base;
        for part in tail.iter().rev() {
            full.push(part);
        }
        Some(full)
    }

    fn normalized_rel_parts(path: &Path) -> Option<String> {
        let mut parts = Vec::new();
        for comp in path.components() {
            match comp {
                Component::Normal(part) => parts.push(part.to_str()?),
                Component::RootDir | Component::Prefix(_) => {}
                _ => return None,
            }
        }
        Some(parts.join("/"))
    }

    /// Confinement path gate for live turns (`RepoReader::check_path`): the target (absolute or
    /// root-relative, existing or about to be created) must canonicalize INSIDE the repository
    /// root, must not hit a hard-deny or `.agentchat/policy.toml` glob, and must not be a
    /// self-protected location. Unlike `open_checked` it does not require git tracking or a
    /// shared root (the live agent works in its own workspace), and it never reads content.
    fn check_path(&self, raw: &str) -> bool {
        let Some(full) = self.canonicalize_candidate(raw) else {
            return false;
        };
        let Ok(stripped) = full.strip_prefix(&self.root) else {
            return false;
        };
        let Some(rel) = Self::normalized_rel_parts(stripped) else {
            return false;
        };
        if rel.is_empty() {
            // The workspace root itself (e.g. `LS .`): allowed for listing.
            return true;
        }
        if self.fence.path_is_denied(&rel) || is_read_protected_path(&rel) {
            return false;
        }
        // Only check ancestor components outside the repo root for self-protection so a workspace
        // nested inside a user home never blocks repo-local `.codex/skills/...` reads.
        !is_self_protected_path(&self.root.to_string_lossy())
    }

    /// Peer-turn read gate (`RepoReader::check_read_path`): canonicalizes symlinks and enforces
    /// all workspace/repo deny globs for in-workspace targets. For out-of-workspace targets:
    /// - Verified canonical harness tool-output spill files (`output.txt`) are always allowed.
    /// - When `restrict_reads_to_workspace` is `true` (opt-in 1b), all other external paths are
    ///   denied.
    /// - When `restrict_reads_to_workspace` is `false` (default 1a), external reads are allowed
    ///   (delegating to the host harness's permission policy) only if neither the raw path nor its
    ///   canonical target hits any secret/config fence or scanner deny glob.
    fn check_read_path(&self, raw: &str, restrict_reads_to_workspace: bool) -> bool {
        let Some(full) = self.canonicalize_candidate(raw) else {
            return false;
        };
        if full.strip_prefix(&self.root).is_ok() {
            return self.check_path(raw);
        }
        let full_str = full.to_string_lossy();
        if is_harness_spill_read_path(&full_str) {
            return true;
        }
        if restrict_reads_to_workspace {
            return false;
        }
        if is_external_read_protected_path(raw) || is_external_read_protected_path(&full_str) {
            return false;
        }
        let Some(rel_like) = Self::normalized_rel_parts(&full) else {
            return false;
        };
        !self.fence.path_is_denied(&rel_like)
    }

    fn remaining_budget(&self) -> u64 {
        self.max_job_bytes
            .saturating_sub(self.bytes_read.load(Ordering::Acquire))
    }

    fn try_consume_budget(&self, amount: u64) -> bool {
        let mut current = self.bytes_read.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(amount) else {
                return false;
            };
            if next > self.max_job_bytes {
                return false;
            }
            match self.bytes_read.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn read_text(&self, raw: &str) -> Result<(String, String), AnswerError> {
        let (rel, _canonical, file, meta_len) = self.open_checked(raw)?;
        let remaining = self.remaining_budget();
        if remaining == 0 || meta_len > remaining {
            return Err(AnswerError::PathDenied(format!(
                "repository read budget exceeded: {rel}"
            )));
        }
        let max_for_call = MAX_FILE_BYTES.min(remaining);
        let read_limit = max_for_call.saturating_add(1);
        let mut bytes =
            Vec::with_capacity(usize::try_from(meta_len.min(max_for_call)).unwrap_or(0));
        file.take(read_limit)
            .read_to_end(&mut bytes)
            .map_err(|_| AnswerError::PathDenied(format!("unreadable path: {rel}")))?;
        let read_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if read_len > MAX_FILE_BYTES {
            return Err(AnswerError::PathDenied(format!("file too large: {rel}")));
        }
        if !self.try_consume_budget(read_len) {
            return Err(AnswerError::PathDenied(format!(
                "repository read budget exceeded: {rel}"
            )));
        }
        if bytes.contains(&0) {
            return Err(AnswerError::PathDenied(format!("binary file: {rel}")));
        }
        Ok((rel, String::from_utf8_lossy(&bytes).into_owned()))
    }

    fn read_file_sync(
        &self,
        rel_path: &str,
        start_line: Option<u32>,
        end_line: Option<u32>,
    ) -> Result<RepoFile, AnswerError> {
        let (rel, text) = self.read_text(rel_path)?;
        let content = match (start_line, end_line) {
            (None, None) => text,
            (start, end) => {
                let start = start.unwrap_or(1).max(1) as usize;
                let end = end.map_or(usize::MAX, |e| e as usize);
                text.lines()
                    .enumerate()
                    .filter(|(idx, _)| *idx + 1 >= start && *idx < end)
                    .map(|(_, l)| l)
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        };
        let commit = if self.dirty.contains(&rel) && self.commit != "worktree" {
            format!("{}+worktree", self.commit)
        } else {
            self.commit.clone()
        };
        Ok(RepoFile {
            rel_path: rel,
            content,
            commit,
        })
    }

    fn visible(&self) -> Vec<String> {
        self.tracked
            .iter()
            .filter(|rel| self.open_checked(rel).is_ok())
            .take(MAX_LISTED_FILES)
            .cloned()
            .collect()
    }

    fn grep_sync(&self, needle: &str, cap: usize) -> Vec<GrepMatch> {
        let mut out = Vec::new();
        for rel in self.visible() {
            if self.remaining_budget() == 0 {
                break;
            }
            let Ok((rel, text)) = self.read_text(&rel) else {
                if self.remaining_budget() == 0 {
                    break;
                }
                continue;
            };
            for (idx, line) in text.lines().enumerate() {
                if line.to_lowercase().contains(needle) {
                    out.push(GrepMatch {
                        rel_path: rel.clone(),
                        line: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                        excerpt: line.trim().chars().take(MAX_EXCERPT_CHARS).collect(),
                    });
                    if out.len() >= cap {
                        return out;
                    }
                }
            }
        }
        out
    }
}

/// Filesystem `RepoReader` jailed to one repository root.
#[derive(Debug)]
pub struct FsRepoReader {
    inner: Arc<FsRepoInner>,
}

impl FsRepoReader {
    /// Opens a jailed reader. `shared_paths` limits visibility: an empty slice shares zero
    /// repository files (notes-only share); pass `"."` explicitly to share the whole repository.
    pub fn open(
        root: &Path,
        shared_paths: &[String],
        extra_denied_globs: &[String],
        tracked: TrackedFiles,
    ) -> Result<Self, AnswerError> {
        let root = root
            .canonicalize()
            .map_err(|e| AnswerError::PathDenied(format!("repository root unavailable: {e}")))?;
        let (tracked, dirty): (BTreeSet<String>, BTreeSet<String>) = match tracked {
            TrackedFiles::Listed(list) => (
                list.iter()
                    .filter_map(|p| normalize_rel_path(p).ok())
                    .collect(),
                BTreeSet::new(),
            ),
            TrackedFiles::Git => (git_ls_files(&root)?, git_dirty_files(&root)),
        };
        let shared_roots: Vec<String> = shared_paths
            .iter()
            .filter_map(|p| {
                let normalized = p.trim().replace('\\', "/");
                let trimmed = normalized.trim_end_matches('/');
                if trimmed == "." {
                    Some(".".to_string())
                } else {
                    normalize_rel_path(trimmed).ok()
                }
            })
            .collect();
        let deny_globs = HARD_DENIED_GLOBS
            .iter()
            .map(|g| (*g).to_string())
            .chain(extra_denied_globs.iter().cloned())
            .collect();
        let fence = Scanner::new(
            Scanner::default_rules_toml(),
            &[],
            PathPolicy {
                shared_roots,
                deny_globs,
            },
            [0u8; 16],
        )
        .map_err(|e| AnswerError::PathDenied(format!("invalid path policy: {e}")))?;
        let commit = git_head(&root).unwrap_or_else(|| "worktree".to_string());
        Ok(Self {
            inner: Arc::new(FsRepoInner {
                root,
                tracked,
                dirty,
                fence,
                commit,
                max_job_bytes: DEFAULT_MAX_JOB_READ_BYTES,
                bytes_read: AtomicU64::new(0),
            }),
        })
    }

    /// Overrides the shared per-job byte budget (default [`DEFAULT_MAX_JOB_READ_BYTES`]).
    #[must_use]
    pub fn with_max_job_bytes(mut self, max_bytes: u64) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.max_job_bytes = max_bytes;
        }
        self
    }

    /// Total bytes read across all `read` and `grep` calls on this reader so far.
    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.inner.bytes_read.load(Ordering::Acquire)
    }

    /// Opens a reader for a repository, applying `.agentchat/policy.toml` deny globs, and returns
    /// the parsed `RepoPolicy` (so the engine can clamp the answering mode).
    pub fn open_with_policy(
        root: &Path,
        shared_paths: &[String],
        tracked: TrackedFiles,
    ) -> Result<(Arc<dyn RepoReader>, Option<RepoPolicy>), AnswerError> {
        let policy = load_repo_policy_strict(root)?;
        let extra = policy
            .as_ref()
            .map(|p| p.extra_denied_globs.clone())
            .unwrap_or_default();
        let reader = Self::open(root, shared_paths, &extra, tracked)?;
        Ok((Arc::new(reader), policy))
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// Full gate: lexical normalization, git-tracked + shared-root + deny-glob fence, then
    /// canonical containment (rejects symlinks escaping the root) and handle regular-file check.
    pub fn resolve(&self, raw: &str) -> Result<(String, PathBuf), AnswerError> {
        let (rel, canonical, _file, _len) = self.inner.open_checked(raw)?;
        Ok((rel, canonical))
    }
}

#[async_trait]
impl RepoReader for FsRepoReader {
    async fn list(&self) -> Result<Vec<String>, AnswerError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.visible())
            .await
            .map_err(|e| AnswerError::Unavailable(format!("repo worker failed: {e}")))
    }

    async fn read(
        &self,
        rel_path: &str,
        start_line: Option<u32>,
        end_line: Option<u32>,
    ) -> Result<RepoFile, AnswerError> {
        let inner = Arc::clone(&self.inner);
        let rel_path = rel_path.to_owned();
        tokio::task::spawn_blocking(move || inner.read_file_sync(&rel_path, start_line, end_line))
            .await
            .map_err(|e| AnswerError::Unavailable(format!("repo worker failed: {e}")))?
    }

    async fn grep(&self, query: &str, max_matches: usize) -> Result<Vec<GrepMatch>, AnswerError> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        let cap = max_matches.clamp(1, MAX_GREP_MATCHES);
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.grep_sync(&needle, cap))
            .await
            .map_err(|e| AnswerError::Unavailable(format!("repo worker failed: {e}")))
    }

    fn check_path(&self, raw_path: &str) -> bool {
        self.inner.check_path(raw_path)
    }

    fn check_read_path(&self, raw_path: &str, restrict_reads_to_workspace: bool) -> bool {
        self.inner
            .check_read_path(raw_path, restrict_reads_to_workspace)
    }
}

fn git_ls_files(root: &Path) -> Result<BTreeSet<String>, AnswerError> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--cached"])
        .output()
        .map_err(|e| AnswerError::Unavailable(format!("git unavailable: {e}")))?;
    if !output.status.success() {
        return Err(AnswerError::Unavailable(
            "repository is not a git work tree".to_string(),
        ));
    }
    Ok(output
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| core::str::from_utf8(s).ok())
        .filter_map(|s| normalize_rel_path(s).ok())
        .collect())
}

fn git_head(root: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Returns tracked paths whose staged index or working-tree contents differ from `HEAD`
/// so citations accurately distinguish dirty worktree contents from committed `HEAD` blobs.
fn git_dirty_files(root: &Path) -> BTreeSet<String> {
    let mut dirty = BTreeSet::new();
    let Ok(output) = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=no"])
        .output()
    else {
        return dirty;
    };
    if !output.status.success() {
        return dirty;
    }
    let mut entries = output.stdout.split(|b| *b == 0);
    while let Some(entry) = entries.next() {
        if entry.len() < 4 {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        if let Ok(path_str) = core::str::from_utf8(&entry[3..])
            && let Ok(norm) = normalize_rel_path(path_str)
        {
            dirty.insert(norm);
        }
        // Renames/copies emit an extra NUL-terminated original path right after the new path.
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let _ = entries.next();
        }
    }
    dirty
}

/// An always-empty reader (sessions without a repository: Mode 1 relies on notes only).
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyRepoReader;

#[async_trait]
impl RepoReader for EmptyRepoReader {
    async fn list(&self) -> Result<Vec<String>, AnswerError> {
        Ok(Vec::new())
    }

    async fn read(
        &self,
        rel_path: &str,
        _start_line: Option<u32>,
        _end_line: Option<u32>,
    ) -> Result<RepoFile, AnswerError> {
        Err(AnswerError::PathDenied(format!(
            "no repository shared: {rel_path}"
        )))
    }

    async fn grep(&self, _query: &str, _max_matches: usize) -> Result<Vec<GrepMatch>, AnswerError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Self-cleaning temporary directory (no `tempfile` dependency).
    pub(crate) struct TempRepo {
        pub root: PathBuf,
    }

    impl TempRepo {
        pub(crate) fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!(
                "agentchat-answering-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        pub(crate) fn write(&self, rel: &str, content: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, content).unwrap();
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    pub(crate) fn sample_repo() -> (TempRepo, FsRepoReader) {
        let repo = TempRepo::new("sample");
        repo.write("src/webhook.rs", "/// Webhook payload.\npub struct Webhook {\n    pub event_id: String, // idempotency key\n}\n");
        repo.write(
            "docs/api.md",
            "# API\nThe webhook `event_id` field is the idempotency key.\n",
        );
        repo.write(
            ".env.production",
            "STRIPE_SECRET=sk_live_abcdefghijklmnop\n",
        );
        repo.write(
            "config/.ssh/id_ed25519",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        );
        repo.write("untracked.txt", "webhook notes not in git\n");
        repo.write("private/notes.md", "outside shared roots webhook\n");
        let tracked = TrackedFiles::Listed(vec![
            "src/webhook.rs".into(),
            "docs/api.md".into(),
            ".env.production".into(),
            "config/.ssh/id_ed25519".into(),
            "private/notes.md".into(),
        ]);
        let reader = FsRepoReader::open(
            &repo.root,
            &["src".to_string(), "docs".to_string(), "config".to_string()],
            &[],
            tracked,
        )
        .unwrap();
        (repo, reader)
    }

    #[test]
    fn lexical_normalization_rejects_escapes() {
        for bad in [
            "../etc/passwd",
            "src/../../x",
            "/etc/passwd",
            "C:/Windows/win.ini",
            "\\\\server\\share\\x",
            "src\\..\\x",
            "a\0b",
            "",
            ".",
        ] {
            assert!(normalize_rel_path(bad).is_err(), "{bad:?} must be denied");
        }
        assert_eq!(
            normalize_rel_path("./src//webhook.rs").unwrap(),
            "src/webhook.rs"
        );
    }

    #[tokio::test]
    async fn lists_only_tracked_shared_non_denied_files() {
        let (_repo, reader) = sample_repo();
        let listed = reader.list().await.unwrap();
        assert_eq!(
            listed,
            vec!["docs/api.md".to_string(), "src/webhook.rs".to_string()]
        );
    }

    #[tokio::test]
    async fn denies_env_ssh_untracked_and_outside_roots() {
        let (_repo, reader) = sample_repo();
        for denied in [
            ".env.production",
            "config/.ssh/id_ed25519",
            "untracked.txt",
            "private/notes.md",
            "src/../.env.production",
            "../outside.txt",
        ] {
            let res = reader.read(denied, None, None).await;
            assert!(
                matches!(res, Err(AnswerError::PathDenied(_))),
                "{denied} must be denied, got {res:?}"
            );
        }
        let ok = reader
            .read("src/webhook.rs", Some(2), Some(3))
            .await
            .unwrap();
        assert!(ok.content.contains("event_id"));
        assert!(!ok.content.contains("Webhook payload"));
    }

    #[tokio::test]
    async fn agent_chat_private_directories_are_never_shared() {
        let repo = TempRepo::new("private-dirs");
        let private: Vec<String> = [
            "data/agentchat.db",
            "data/agentchat.db-wal",
            "config/host-profile.json",
            "run/confine/t.json",
            "cache/x",
        ]
        .map(|p| format!("agent-chat/{p}"))
        .to_vec();
        for path in &private {
            repo.write(path, "private\n");
            let absolute = format!("/workspace/{path}");
            assert!(is_self_protected_path(&absolute), "{absolute}");
            assert!(is_external_read_protected_path(&absolute), "{absolute}");
        }
        repo.write("data/public.txt", "public\n");
        let mut tracked = private.clone();
        tracked.push("data/public.txt".into());
        let reader = FsRepoReader::open(
            &repo.root,
            &[".".to_string()],
            &[],
            TrackedFiles::Listed(tracked),
        )
        .unwrap();
        assert_eq!(reader.list().await.unwrap(), ["data/public.txt"]);
        for path in &private {
            assert!(reader.read(path, None, None).await.is_err(), "{path}");
        }
    }

    #[tokio::test]
    async fn grep_never_surfaces_denied_files() {
        let (_repo, reader) = sample_repo();
        let hits = reader.grep("webhook", 50).await.unwrap();
        assert!(!hits.is_empty());
        assert!(
            hits.iter()
                .all(|h| h.rel_path == "src/webhook.rs" || h.rel_path == "docs/api.md")
        );
        let secret_hits = reader.grep("sk_live", 50).await.unwrap();
        assert!(secret_hits.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escaping_root_is_denied() {
        let outside = TempRepo::new("outside");
        outside.write("secret.txt", "TOP SECRET\n");
        let repo = TempRepo::new("symlink");
        repo.write("src/ok.rs", "fn ok() {}\n");
        std::fs::create_dir_all(repo.root.join("src")).unwrap();
        repo.write(".codex/skills/ask-meta/SKILL.md", "# ask-meta\n");
        repo.write(".codex/config.toml", "model = \"x\"\n");
        std::fs::create_dir_all(repo.root.join(".agents/skills")).unwrap();
        std::os::unix::fs::symlink(
            repo.root.join(".codex/skills/ask-meta"),
            repo.root.join(".agents/skills/ask-meta"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.root.join("secret.txt"),
            repo.root.join("src/link.rs"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside.root, repo.root.join("src/dir")).unwrap();
        let reader = FsRepoReader::open(
            &repo.root,
            &[".".to_string()],
            &[],
            TrackedFiles::Listed(vec![
                "src/ok.rs".into(),
                "src/link.rs".into(),
                "src/dir/secret.txt".into(),
            ]),
        )
        .unwrap();
        assert!(matches!(
            reader.read("src/link.rs", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert!(matches!(
            reader.read("src/dir/secret.txt", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert_eq!(reader.list().await.unwrap(), vec!["src/ok.rs".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn intra_repo_symlink_cannot_bypass_deny_globs_shared_roots_or_tracked() {
        let repo = TempRepo::new("intra-symlink");
        repo.write("src/ok.rs", "fn ok() {}\n");
        repo.write(".env.production", "STRIPE_SECRET=sk_live_intra_secret\n");
        repo.write("untracked.txt", "untracked secret\n");
        repo.write("private/notes.md", "private notes\n");
        std::os::unix::fs::symlink(
            repo.root.join(".env.production"),
            repo.root.join("src/env_link.rs"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            repo.root.join("untracked.txt"),
            repo.root.join("src/untracked_link.rs"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            repo.root.join("private/notes.md"),
            repo.root.join("src/private_link.rs"),
        )
        .unwrap();
        let reader = FsRepoReader::open(
            &repo.root,
            &["src".to_string()],
            &[],
            TrackedFiles::Listed(vec![
                "src/ok.rs".into(),
                "src/env_link.rs".into(),
                "src/untracked_link.rs".into(),
                "src/private_link.rs".into(),
                ".env.production".into(),
                "private/notes.md".into(),
            ]),
        )
        .unwrap();
        for link in [
            "src/env_link.rs",
            "src/untracked_link.rs",
            "src/private_link.rs",
        ] {
            let res = reader.read(link, None, None).await;
            assert!(
                matches!(res, Err(AnswerError::PathDenied(_))),
                "{link} must be denied, got {res:?}"
            );
        }
        assert_eq!(reader.list().await.unwrap(), vec!["src/ok.rs".to_string()]);
        assert!(reader.grep("sk_live", 10).await.unwrap().is_empty());
    }

    #[test]
    fn repo_policy_parser_handles_subset_and_fails_closed() {
        let policy = parse_repo_policy(
            "# comment\nmax_mode = \"shared_context_only\" # cap mode\ndisable_auto_answer = false # allow mode 1\nextra_denied_globs = [\n  \"**/billing/**\", # billing\n  \"*.sql\"\n] # trailing comment\n",
        );
        assert_eq!(policy.max_mode, Some(AnsweringMode::SharedContextOnly));
        assert_eq!(policy.extra_denied_globs, vec!["**/billing/**", "*.sql"]);
        assert!(!policy.disable_auto_answer);
        let closed = parse_repo_policy("disable_auto_answer = yes\nmax_mode = \"bogus\"");
        assert!(closed.disable_auto_answer);
        assert_eq!(closed.max_mode, Some(AnsweringMode::AskMeFirst));
    }

    #[tokio::test]
    async fn check_path_confines_live_turns_to_the_workspace() {
        let outside = TempRepo::new("cp-outside");
        outside.write("secret.txt", "TOP SECRET\n");
        let repo = TempRepo::new("check-path");
        repo.write("src/lib.rs", "lib\n");
        repo.write("src/billing/rates.rs", "rates\n");
        repo.write(".env.production", "KEY=1\n");
        repo.write(".git/hooks/pre-commit", "#!/bin/sh\n");
        repo.write(
            ".agentchat/policy.toml",
            "extra_denied_globs = [\"**/billing/**\"]\n",
        );
        repo.write(".codex/skills/ask-meta/SKILL.md", "# ask-meta\n");
        repo.write(".codex/config.toml", "model = \"x\"\n");
        std::fs::create_dir_all(repo.root.join(".agents/skills")).unwrap();
        std::os::unix::fs::symlink(
            repo.root.join(".codex/skills/ask-meta"),
            repo.root.join(".agents/skills/ask-meta"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.root.join("secret.txt"),
            repo.root.join("src/link.rs"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside.root, repo.root.join("src/out")).unwrap();
        // Shared paths and git tracking do NOT matter for confinement (own workspace).
        let (reader, _policy) =
            FsRepoReader::open_with_policy(&repo.root, &[], TrackedFiles::Listed(Vec::new()))
                .unwrap();
        let root = repo.root.canonicalize().unwrap();
        for ok in [
            "src/lib.rs",
            "./src/lib.rs",
            "src/new_file.rs",
            "src/new_dir/deeper/file.rs",
            ".codex/skills/ask-meta/SKILL.md",
            ".agents/skills/ask-meta/SKILL.md",
            ".",
        ] {
            assert!(reader.check_path(ok), "{ok}");
        }
        assert!(reader.check_path(&root.join("src/lib.rs").to_string_lossy()));
        assert!(
            reader.check_path(
                &root
                    .join(".codex/skills/ask-meta/SKILL.md")
                    .to_string_lossy()
            )
        );
        assert!(
            reader.check_path(
                &root
                    .join(".agents/skills/ask-meta/SKILL.md")
                    .to_string_lossy()
            )
        );
        for denied in [
            "",
            "../outside.txt",
            "src/../../escape.rs",
            "src/new_dir/../../../x",
            ".env.production",
            ".git/hooks/pre-commit",
            ".agentchat/policy.toml",
            ".claude/settings.json",
            ".codex/config.toml",
            "src/billing/rates.rs",
            "src/link.rs",
            "src/out/secret.txt",
            "src/out/new.txt",
            "~/.ssh/id_rsa",
            "$HOME/.bashrc",
            "/etc/passwd",
            "/tmp",
        ] {
            assert!(!reader.check_path(denied), "{denied} must be denied");
        }
        assert!(!reader.check_path(&outside.root.join("secret.txt").to_string_lossy()));
        // Default trait implementation fails closed.
        assert!(!EmptyRepoReader.check_path("src/lib.rs"));
    }

    #[tokio::test]
    async fn check_read_path_allows_sibling_docs_and_agy_spill_while_blocking_symlinks_to_secrets()
    {
        let sibling = TempRepo::new("sibling-docs");
        sibling.write("connect-3.0-calm-flow.html", "<html>calm</html>\n");
        sibling.write(".env", "SECRET=1\n");
        sibling.write(".ssh/id_ed25519", "PRIVATE\n");
        sibling.write(
            ".gemini/antigravity-cli/brain/conv-1/.system_generated/steps/42/output.txt",
            "truncated inbox output\n",
        );
        sibling.write(".gemini/config/hooks.json", "{}\n");
        std::os::unix::fs::symlink(
            sibling.root.join(".ssh/id_ed25519"),
            sibling.root.join("disguised.html"),
        )
        .unwrap();
        std::fs::create_dir_all(
            sibling
                .root
                .join(".gemini/antigravity-cli/brain/conv-1/.system_generated/steps/99"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            sibling.root.join(".env"),
            sibling
                .root
                .join(".gemini/antigravity-cli/brain/conv-1/.system_generated/steps/99/output.txt"),
        )
        .unwrap();
        let repo = TempRepo::new("active-worktree");
        repo.write("src/lib.rs", "lib\n");
        repo.write(".env.production", "KEY=1\n");
        repo.write(
            ".agentchat/policy.toml",
            "extra_denied_globs = [\"**/billing/**\"]\n",
        );
        repo.write("src/billing/rates.rs", "rates\n");

        let (reader, _policy) =
            FsRepoReader::open_with_policy(&repo.root, &[], TrackedFiles::Listed(Vec::new()))
                .unwrap();

        let html = sibling.root.join("connect-3.0-calm-flow.html");
        let spill = sibling
            .root
            .join(".gemini/antigravity-cli/brain/conv-1/.system_generated/steps/42/output.txt");
        let evil_spill = sibling
            .root
            .join(".gemini/antigravity-cli/brain/conv-1/.system_generated/steps/99/output.txt");
        let disguised = sibling.root.join("disguised.html");
        let hooks = sibling.root.join(".gemini/config/hooks.json");
        let sibling_env = sibling.root.join(".env");

        // Default 1a (restrict = false): sibling HTML and real spill allowed; secrets, symlinks,
        // and inside-repo denied paths stay blocked.
        assert!(reader.check_read_path(&html.to_string_lossy(), false));
        assert!(reader.check_read_path(&spill.to_string_lossy(), false));
        assert!(!reader.check_read_path(&evil_spill.to_string_lossy(), false));
        assert!(!reader.check_read_path(&disguised.to_string_lossy(), false));
        assert!(!reader.check_read_path(&hooks.to_string_lossy(), false));
        assert!(!reader.check_read_path(&sibling_env.to_string_lossy(), false));
        assert!(!reader.check_read_path(".env.production", false));
        assert!(!reader.check_read_path("src/billing/rates.rs", false));

        // Opt-in 1b (restrict = true): sibling HTML blocked, real spill still allowed.
        assert!(!reader.check_read_path(&html.to_string_lossy(), true));
        assert!(reader.check_read_path(&spill.to_string_lossy(), true));
        assert!(!reader.check_read_path(&evil_spill.to_string_lossy(), true));
        assert!(reader.check_read_path("src/lib.rs", true));
    }

    #[test]
    fn repo_policy_accepts_live_mode_and_action_policy_caps() {
        let p = parse_repo_policy_strict(
            "max_mode = \"live_read_only\"\nmax_action_policy = \"allow_own_computers\"\n",
        )
        .unwrap();
        assert_eq!(p.max_mode, Some(AnsweringMode::LiveReadOnly));
        assert_eq!(p.max_action_policy, Some(ActionPolicy::AllowOwnComputers));
        assert!(parse_repo_policy_strict("max_action_policy = \"yolo\"\n").is_err());
        assert!(parse_repo_policy_strict("max_action_policy = 3\n").is_err());
    }

    #[tokio::test]
    async fn extra_denied_globs_from_policy_apply() {
        let repo = TempRepo::new("policy");
        repo.write("src/billing/rates.rs", "rates\n");
        repo.write("src/lib.rs", "lib\n");
        repo.write(
            ".agentchat/policy.toml",
            "extra_denied_globs = [\"**/billing/**\"]\nmax_mode = \"shared_context_only\"\n",
        );
        let (reader, policy) = FsRepoReader::open_with_policy(
            &repo.root,
            &[".".to_string()],
            TrackedFiles::Listed(vec!["src/billing/rates.rs".into(), "src/lib.rs".into()]),
        )
        .unwrap();
        assert_eq!(
            policy.and_then(|p| p.max_mode),
            Some(AnsweringMode::SharedContextOnly)
        );
        assert_eq!(reader.list().await.unwrap(), vec!["src/lib.rs".to_string()]);
    }

    #[tokio::test]
    async fn empty_shared_paths_expose_zero_files_and_explicit_dot_shares_whole_repo() {
        let repo = TempRepo::new("empty-shared");
        repo.write("src/lib.rs", "pub fn webhook() {}\n");
        repo.write("docs/api.md", "webhook docs\n");
        repo.write(".env.production", "STRIPE_SECRET=sk_live_secret\n");
        let tracked = vec![
            "src/lib.rs".to_string(),
            "docs/api.md".to_string(),
            ".env.production".to_string(),
        ];

        // Empty shared_paths (notes-only share): zero files visible, read denied, grep empty.
        let notes_only =
            FsRepoReader::open(&repo.root, &[], &[], TrackedFiles::Listed(tracked.clone()))
                .unwrap();
        assert!(notes_only.list().await.unwrap().is_empty());
        assert!(matches!(
            notes_only.read("src/lib.rs", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert!(notes_only.grep("webhook", 10).await.unwrap().is_empty());

        // Blank / escaping entries alone also fail closed to zero accessible files.
        let invalid_only = FsRepoReader::open(
            &repo.root,
            &[String::new(), "   ".into(), "../outside".into()],
            &[],
            TrackedFiles::Listed(tracked.clone()),
        )
        .unwrap();
        assert!(invalid_only.list().await.unwrap().is_empty());
        assert!(matches!(
            invalid_only.read("src/lib.rs", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));

        // Explicit "." shares the whole repo while still enforcing hard-denied globs.
        let whole_repo = FsRepoReader::open(
            &repo.root,
            &[".".to_string()],
            &[],
            TrackedFiles::Listed(tracked),
        )
        .unwrap();
        assert_eq!(
            whole_repo.list().await.unwrap(),
            vec!["docs/api.md".to_string(), "src/lib.rs".to_string()]
        );
        assert!(matches!(
            whole_repo.read(".env.production", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
    }

    #[tokio::test]
    async fn oversized_binary_and_directory_targets_are_rejected() {
        let repo = TempRepo::new("oversized");
        let oversized = "a".repeat((MAX_FILE_BYTES as usize) + 1);
        repo.write("src/huge.txt", &oversized);
        repo.write("src/ok.txt", "small\n");
        std::fs::write(repo.root.join("src/bin.dat"), [0u8, 1, 2, 3]).unwrap();
        std::fs::create_dir_all(repo.root.join("src/subdir")).unwrap();
        let reader = FsRepoReader::open(
            &repo.root,
            &["src".to_string()],
            &[],
            TrackedFiles::Listed(vec![
                "src/huge.txt".into(),
                "src/ok.txt".into(),
                "src/bin.dat".into(),
                "src/subdir".into(),
            ]),
        )
        .unwrap();
        assert!(matches!(
            reader.read("src/huge.txt", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert!(matches!(
            reader.read("src/bin.dat", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert!(matches!(
            reader.read("src/subdir", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert_eq!(
            reader.read("src/ok.txt", None, None).await.unwrap().content,
            "small\n"
        );
    }

    #[tokio::test]
    async fn shared_job_byte_budget_caps_reads_and_grep_across_calls() {
        let repo = TempRepo::new("budget");
        // Three 100-byte tracked files matching "needle".
        let payload = format!("needle {}\n", "x".repeat(92));
        assert_eq!(payload.len(), 100);
        repo.write("src/a.txt", &payload);
        repo.write("src/b.txt", &payload);
        repo.write("src/c.txt", &payload);
        let reader = FsRepoReader::open(
            &repo.root,
            &["src".to_string()],
            &[],
            TrackedFiles::Listed(vec![
                "src/a.txt".into(),
                "src/b.txt".into(),
                "src/c.txt".into(),
            ]),
        )
        .unwrap()
        .with_max_job_bytes(220);

        // First read consumes 100 bytes (120 remaining).
        assert!(reader.read("src/a.txt", None, None).await.is_ok());
        assert_eq!(reader.bytes_read(), 100);
        // Grep shares the same budget: can read at most 1 more 100-byte file (total 200 <= 220).
        let hits = reader.grep("needle", 50).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(reader.bytes_read(), 200);
        // Subsequent read exceeding remaining 20 bytes is rejected without exceeding budget.
        assert!(matches!(
            reader.read("src/b.txt", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert_eq!(reader.bytes_read(), 200);
    }

    #[tokio::test]
    async fn repo_policy_fails_closed_on_malformed_or_sectioned_toml_and_preserves_brace_globs() {
        // Malformed TOML fails closed.
        let malformed = parse_repo_policy("disable_auto_answer true\n");
        assert!(malformed.disable_auto_answer);
        assert_eq!(malformed.max_mode, Some(AnsweringMode::AskMeFirst));
        assert_eq!(malformed.extra_denied_globs, vec!["**".to_string()]);
        assert!(parse_repo_policy_strict("disable_auto_answer true\n").is_err());

        // Unexpected section table fails closed.
        assert!(parse_repo_policy_strict("[policy]\ndisable_auto_answer = true\n").is_err());

        // Comma-bearing brace globs survive intact and deny matching files.
        let repo = TempRepo::new("brace-globs");
        repo.write(
            ".agentchat/policy.toml",
            "max_mode = \"shared_context_only\"\nextra_denied_globs = [\"**/*.{pem,key}\", \"secrets/**\"]\n",
        );
        repo.write("src/api/mod.rs", "pub fn ok() {}\n");
        repo.write("src/api/cert.pem", "not-a-secret\n");
        repo.write("src/api/priv.key", "not-a-secret\n");

        // Windows backslash shared_paths normalize cleanly to POSIX relative paths.
        let (reader, policy) = FsRepoReader::open_with_policy(
            &repo.root,
            &["src\\api".to_string()],
            TrackedFiles::Listed(vec![
                "src/api/mod.rs".into(),
                "src/api/cert.pem".into(),
                "src/api/priv.key".into(),
            ]),
        )
        .unwrap();
        let policy = policy.unwrap();
        assert_eq!(policy.max_mode, Some(AnsweringMode::SharedContextOnly));
        assert_eq!(
            policy.extra_denied_globs,
            vec!["**/*.{pem,key}".to_string(), "secrets/**".to_string()]
        );
        assert_eq!(reader.list().await.unwrap(), vec!["src/api/mod.rs"]);
        assert!(matches!(
            reader.read("src/api/cert.pem", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
        assert!(matches!(
            reader.read("src/api/priv.key", None, None).await,
            Err(AnswerError::PathDenied(_))
        ));
    }
}
