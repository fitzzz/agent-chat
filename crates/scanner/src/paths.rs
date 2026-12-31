//! Git-tracked, shared-root path fence.
//!
//! Pure: the IO adapter (`RepoReader`) supplies the requested repository-relative path,
//! the canonical (symlink-resolved) path re-expressed relative to the repository root,
//! and whether the file is tracked by git. This module decides.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::RulePackError;

/// Hard-denied globs (case-insensitive, `*` does not cross `/`). Always applied in
/// addition to caller-supplied globs (`PathPolicy.deny_globs`, `RepoPolicy.extra_denied_globs`).
pub const DEFAULT_DENY_GLOBS: &[&str] = &[
    "**/.env*",
    "**/.ssh/**",
    "**/*.pem",
    "**/*.key",
    "**/id_*",
    "**/.aws/**",
    "**/.gnupg/**",
    "**/.kube/**",
    "**/kubeconfig*",
    "**/.netrc",
    "**/_netrc",
    "**/.npmrc",
    "**/.pypirc",
    "**/.git-credentials",
    "**/.git/**",
    "**/.docker/config.json",
    "**/secrets/**",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/*.keystore",
    "**/*.kdbx",
    "**/*.tfstate",
    "**/*.tfstate.*",
    "**/.htpasswd",
    "**/.cargo/credentials.toml",
    "**/.cargo/credentials",
    "**/.local/share/keyrings/**",
    "**/.password-store/**",
    "**/.pgpass",
    "**/.vault-token",
    "**/.azure/**",
    "**/.terraform.d/**",
    "**/.claude.json",
    "**/agent-chat/secrets/**",
    "**/agent-chat/state/**",
    "**/agent-chat/data/**",
    "**/agent-chat/config/**",
    "**/agent-chat/run/**",
    "**/agent-chat/cache/**",
    "**/agent-chat/grokbot/**",
    "**/agent-chat/profiles/**",
    "**/agent-chat/attachments/**",
    "**/agentchat/attachments/**",
    "**/agentchat.db",
    "**/agentchat.db-wal",
    "**/agentchat.db-shm",
    // Browser credential & cookie SQLite stores (Linux, macOS, Windows)
    "**/google-chrome/**",
    "**/chromium/**",
    "**/brave-browser/**",
    "**/microsoft-edge/**",
    "**/Google/Chrome/**",
    "**/BraveSoftware/**",
    "**/Microsoft/Edge/**",
    "**/.mozilla/firefox/**",
    "**/Mozilla/Firefox/**",
    "**/Library/Application Support/Firefox/**",
    "**/Library/Cookies/**",
    "**/Library/Safari/**",
    "**/cookies.sqlite",
    "**/key4.db",
    "**/logins.json",
    "**/Login Data",
];

/// Why a path was refused. Deliberately coarse: callers surface only `PolicyDenied`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathDenied {
    NotGitTracked,
    /// Absolute, drive-letter, UNC/device, home-relative, or `..` traversal.
    Escape,
    /// Control characters, NTFS alternate data streams, reserved device names, 8.3 short
    /// names, or trailing dots/spaces that alias another file on Windows.
    Malformed,
    /// Symlink (or other indirection) resolved outside the repository or shared roots.
    SymlinkEscape,
    DeniedGlob,
    OutsideSharedRoots,
}

impl PathDenied {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotGitTracked => "path is not git-tracked",
            Self::Escape => "path escapes shared root",
            Self::Malformed => "path is malformed",
            Self::SymlinkEscape => "path resolves outside shared root",
            Self::DeniedGlob => "path denied by policy",
            Self::OutsideSharedRoots => "path is outside shared_roots",
        }
    }
}

impl core::fmt::Display for PathDenied {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Input to [`PathFence::check`].
#[derive(Clone, Copy, Debug)]
pub struct PathCandidate<'a> {
    /// Repository-relative path as requested (by a model tool call or a ref).
    pub requested: &'a str,
    /// Canonical, symlink-resolved path re-expressed relative to the repository root
    /// (`None` when the adapter verified it is not an indirection). A resolution outside
    /// the root must be passed as an absolute path or with leading `..` components.
    pub resolved: Option<&'a str>,
    pub is_git_tracked: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PathFence {
    shared_roots: Vec<String>,
    deny: GlobSet,
    deny_dirs: GlobSet,
}

fn build_glob(pat: &str) -> Result<globset::Glob, RulePackError> {
    GlobBuilder::new(pat)
        .case_insensitive(true)
        .literal_separator(true)
        .backslash_escape(true)
        .build()
        .map_err(|err| RulePackError::InvalidGlob {
            glob: pat.to_string(),
            message: err.to_string(),
        })
}

impl PathFence {
    pub(crate) fn new(
        shared_roots: &[String],
        extra_deny: &[String],
    ) -> Result<Self, RulePackError> {
        let mut builder = GlobSetBuilder::new();
        let mut dir_builder = GlobSetBuilder::new();
        for pat in DEFAULT_DENY_GLOBS
            .iter()
            .copied()
            .chain(extra_deny.iter().map(String::as_str))
        {
            if let Some(dir_pat) = pat.strip_suffix("/**") {
                builder.add(build_glob(pat)?);
                if !dir_pat.is_empty() {
                    dir_builder.add(build_glob(dir_pat)?);
                }
            } else if let Some(dir_pat) = pat.strip_suffix('/') {
                let dir_pat = dir_pat.trim_end_matches('/');
                if !dir_pat.is_empty() {
                    builder.add(build_glob(&format!("{dir_pat}/**"))?);
                    dir_builder.add(build_glob(dir_pat)?);
                } else {
                    builder.add(build_glob(pat)?);
                }
            } else {
                builder.add(build_glob(pat)?);
            }
        }
        let deny = builder.build().map_err(|err| RulePackError::InvalidGlob {
            glob: "<set>".to_string(),
            message: err.to_string(),
        })?;
        let deny_dirs = dir_builder
            .build()
            .map_err(|err| RulePackError::InvalidGlob {
                glob: "<dir-set>".to_string(),
                message: err.to_string(),
            })?;
        let mut roots = Vec::with_capacity(shared_roots.len());
        for root in shared_roots {
            let trimmed = root.trim();
            if trimmed == "." || trimmed == "./" {
                roots.push(String::new());
                continue;
            }
            let norm = normalize(trimmed).map_err(|denied| RulePackError::InvalidGlob {
                glob: root.clone(),
                message: format!("invalid shared root: {denied}"),
            })?;
            roots.push(norm);
        }
        Ok(Self {
            shared_roots: roots,
            deny,
            deny_dirs,
        })
    }

    /// Syntactic deny-glob check only (no tracking/containment), for refs and citations.
    pub(crate) fn is_denied(&self, path: &str) -> bool {
        match normalize(path) {
            Ok(norm) => self.deny_match(&norm),
            Err(_) => true,
        }
    }

    fn deny_match(&self, norm: &str) -> bool {
        if self.deny.is_match(norm) {
            return true;
        }
        // Test every real ancestor path (including `norm` itself) against directory-subtree
        // patterns only, so protected directories like `secrets` or `.ssh` are denied when
        // requested directly while file rules like `src/x` or `src/?` never deny sibling files.
        let mut acc = String::new();
        for comp in norm.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(comp);
            if self.deny_dirs.is_match(acc.as_str()) {
                return true;
            }
        }
        false
    }

    fn contained(&self, norm: &str) -> bool {
        self.shared_roots.iter().any(|root| {
            root.is_empty()
                || norm == root
                || norm
                    .strip_prefix(root.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    pub(crate) fn check(&self, c: &PathCandidate<'_>) -> Result<String, PathDenied> {
        let norm = normalize(c.requested)?;
        if self.deny_match(&norm) {
            return Err(PathDenied::DeniedGlob);
        }
        if !self.contained(&norm) {
            return Err(PathDenied::OutsideSharedRoots);
        }
        if let Some(resolved) = c.resolved {
            let target = match normalize(resolved) {
                Ok(t) => t,
                Err(PathDenied::Escape) => return Err(PathDenied::SymlinkEscape),
                Err(other) => return Err(other),
            };
            if self.deny_match(&target) {
                return Err(PathDenied::DeniedGlob);
            }
            if !self.contained(&target) {
                return Err(PathDenied::SymlinkEscape);
            }
        }
        if !c.is_git_tracked {
            return Err(PathDenied::NotGitTracked);
        }
        Ok(norm)
    }
}

const RESERVED_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
    "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Normalizes a repository-relative path into `a/b/c` form or refuses it.
pub(crate) fn normalize(raw: &str) -> Result<String, PathDenied> {
    if raw.is_empty() || raw.len() > 4_096 {
        return Err(PathDenied::Malformed);
    }
    if raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    }) {
        return Err(PathDenied::Malformed);
    }
    let unified = raw.replace('\\', "/");
    if unified.starts_with('/') || unified.starts_with('~') {
        return Err(PathDenied::Escape);
    }
    let bytes = unified.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err(PathDenied::Escape);
    }
    if unified.contains(':') {
        return Err(PathDenied::Malformed);
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in unified.split('/') {
        match comp {
            "" | "." => {}
            ".." => return Err(PathDenied::Escape),
            other => {
                if other.ends_with('.') || other.ends_with(' ') || other.starts_with(' ') {
                    return Err(PathDenied::Malformed);
                }
                let stem = other
                    .split('.')
                    .next()
                    .unwrap_or(other)
                    .to_ascii_uppercase();
                if RESERVED_DEVICE_NAMES.contains(&stem.trim_end()) {
                    return Err(PathDenied::Malformed);
                }
                let b = other.as_bytes();
                if b.windows(2)
                    .any(|w| matches!(w, [b'~', d] if d.is_ascii_digit()))
                {
                    return Err(PathDenied::Malformed);
                }
                if other.contains(['*', '?', '"', '<', '>', '|']) {
                    return Err(PathDenied::Malformed);
                }
                parts.push(other);
            }
        }
    }
    if parts.is_empty() {
        return Err(PathDenied::Malformed);
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fence() -> PathFence {
        PathFence::new(
            &["src".to_string(), "docs".to_string()],
            &["**/*.sqlite".to_string()],
        )
        .unwrap()
    }

    fn ok(req: &str) -> PathCandidate<'_> {
        PathCandidate {
            requested: req,
            resolved: None,
            is_git_tracked: true,
        }
    }

    #[test]
    fn normalization_rules() {
        assert_eq!(normalize("./src//lib.rs").unwrap(), "src/lib.rs");
        assert_eq!(normalize("src\\main.rs").unwrap(), "src/main.rs");
        assert_eq!(normalize("../etc/passwd"), Err(PathDenied::Escape));
        assert_eq!(normalize("src/../../x"), Err(PathDenied::Escape));
        assert_eq!(normalize("/etc/passwd"), Err(PathDenied::Escape));
        assert_eq!(normalize("C:\\Windows\\x"), Err(PathDenied::Escape));
        assert_eq!(normalize("\\\\?\\C:\\x"), Err(PathDenied::Escape));
        assert_eq!(normalize("\\\\server\\share\\x"), Err(PathDenied::Escape));
        assert_eq!(normalize("~/.ssh/id_rsa"), Err(PathDenied::Escape));
        assert_eq!(normalize("src/file.txt:stream"), Err(PathDenied::Malformed));
        assert_eq!(normalize("src/CON.txt"), Err(PathDenied::Malformed));
        assert_eq!(normalize("src/ENVPRO~1"), Err(PathDenied::Malformed));
        assert_eq!(normalize("src/.env."), Err(PathDenied::Malformed));
        assert_eq!(normalize("src/a\0b"), Err(PathDenied::Malformed));
        assert_eq!(normalize("foo..bar/x").unwrap(), "foo..bar/x");
    }

    #[test]
    fn fence_decisions() {
        let f = fence();
        assert_eq!(f.check(&ok("src/lib.rs")).unwrap(), "src/lib.rs");
        assert_eq!(
            f.check(&ok("src/.env.production")),
            Err(PathDenied::DeniedGlob)
        );
        assert_eq!(f.check(&ok("src/.ENV")), Err(PathDenied::DeniedGlob));
        assert_eq!(
            f.check(&ok("src/secrets/db.txt")),
            Err(PathDenied::DeniedGlob)
        );
        assert_eq!(f.check(&ok("src/secrets")), Err(PathDenied::DeniedGlob));
        assert_eq!(f.check(&ok("src/x.sqlite")), Err(PathDenied::DeniedGlob));
        assert_eq!(
            f.check(&ok("Cargo.toml")),
            Err(PathDenied::OutsideSharedRoots)
        );
        assert_eq!(
            f.check(&ok("srcx/lib.rs")),
            Err(PathDenied::OutsideSharedRoots)
        );
        let untracked = PathCandidate {
            is_git_tracked: false,
            ..ok("src/lib.rs")
        };
        assert_eq!(f.check(&untracked), Err(PathDenied::NotGitTracked));
        let link_out = PathCandidate {
            resolved: Some("../outside/.bashrc"),
            ..ok("src/link")
        };
        assert_eq!(f.check(&link_out), Err(PathDenied::SymlinkEscape));
        let link_abs = PathCandidate {
            resolved: Some("/home/u/.aws/credentials"),
            ..ok("src/link")
        };
        assert_eq!(f.check(&link_abs), Err(PathDenied::SymlinkEscape));
        let link_env = PathCandidate {
            resolved: Some(".env.production"),
            ..ok("docs/config.txt")
        };
        assert_eq!(f.check(&link_env), Err(PathDenied::DeniedGlob));
        let link_root = PathCandidate {
            resolved: Some("Cargo.toml"),
            ..ok("src/link")
        };
        assert_eq!(f.check(&link_root), Err(PathDenied::SymlinkEscape));
    }

    #[test]
    fn agent_chat_private_directories_are_always_denied() {
        let f = PathFence::new(&[".".to_string()], &[]).unwrap();
        for dir in [
            "secrets", "state", "data", "config", "run", "cache", "grokbot", "profiles",
        ] {
            for path in [
                format!("agent-chat/{dir}"),
                format!("agent-chat/{dir}/x.json"),
                format!("nested/Agent-Chat/{dir}/deep/x.json"),
            ] {
                assert_eq!(f.check(&ok(&path)), Err(PathDenied::DeniedGlob), "{path}");
            }
        }
        // Only the product's own directories are fenced, not look-alikes in a normal repo.
        for path in ["connectors/grokbot/src/lib.rs", "src/state/mod.rs"] {
            assert!(f.check(&ok(path)).is_ok(), "{path}");
        }
    }

    #[test]
    fn empty_shared_roots_fail_closed() {
        let f = PathFence::new(&[], &[]).unwrap();
        assert_eq!(
            f.check(&ok("src/lib.rs")),
            Err(PathDenied::OutsideSharedRoots)
        );
        assert!(
            PathFence::new(&[String::new()], &[]).is_err(),
            "empty string root must not silently share whole repo"
        );
        assert!(PathFence::new(&["   ".to_string()], &[]).is_err());
        assert_eq!(
            normalize("src/a\u{E0041}b"),
            Err(PathDenied::Malformed),
            "unicode tag chars must be rejected in paths"
        );
        let all = PathFence::new(&[".".to_string()], &[]).unwrap();
        assert!(all.check(&ok("src/lib.rs")).is_ok());
    }

    #[test]
    fn file_deny_globs_do_not_block_sibling_files() {
        let f = PathFence::new(
            &[".".to_string()],
            &[
                "src/x".to_string(),
                "docs/?".to_string(),
                "private/".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(f.check(&ok("src/x")), Err(PathDenied::DeniedGlob));
        assert_eq!(f.check(&ok("src/ok.rs")).unwrap(), "src/ok.rs");
        assert_eq!(f.check(&ok("docs/a")), Err(PathDenied::DeniedGlob));
        assert_eq!(f.check(&ok("docs/readme.md")).unwrap(), "docs/readme.md");
        assert_eq!(f.check(&ok("private")), Err(PathDenied::DeniedGlob));
        assert_eq!(
            f.check(&ok("private/secret.txt")),
            Err(PathDenied::DeniedGlob)
        );
        assert_eq!(f.check(&ok(".ssh")), Err(PathDenied::DeniedGlob));
        assert_eq!(f.check(&ok("a/secrets")), Err(PathDenied::DeniedGlob));
    }

    #[test]
    fn sqlite_workspace_dbs_allowed_while_agentchat_and_browser_credential_dbs_denied() {
        let f = PathFence::new(&[".".to_string()], &[]).unwrap();
        assert_eq!(f.check(&ok("data/app.sqlite")).unwrap(), "data/app.sqlite");
        assert_eq!(
            f.check(&ok("fixtures/sample.db")).unwrap(),
            "fixtures/sample.db"
        );
        for blocked in [
            "agentchat.db",
            "state/agentchat.db-wal",
            "state/agentchat.db-shm",
            ".mozilla/firefox/default/cookies.sqlite",
            "profiles/key4.db",
            "profiles/logins.json",
            "Default/Login Data",
            "Google/Chrome/Default/Cookies",
            "Library/Cookies/Cookies.binarycookies",
            "agent-chat/attachments/blobs/bl_123",
        ] {
            assert_eq!(
                f.check(&ok(blocked)),
                Err(PathDenied::DeniedGlob),
                "{blocked} must be denied by DEFAULT_DENY_GLOBS"
            );
        }
    }
}
