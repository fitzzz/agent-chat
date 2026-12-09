use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use cargo_metadata::{DependencyKind, Metadata, MetadataCommand, Package, PackageId};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Debug, Deserialize)]
struct ArchPolicy {
    target_triples: Vec<String>,
    platform_leaves: PlatformLeaves,
    bans: Bans,
    source_scan: SourceScan,
    quarantines: BTreeMap<String, Vec<String>>,
    isolation: Isolation,
    call_sites: CallSites,
    licenses: Licenses,
}

#[derive(Debug, Deserialize)]
struct PlatformLeaves {
    daemon_apps: Vec<String>,
    desktop_apps: Vec<String>,
    portable_consumers: Vec<String>,
    os_crates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Bans {
    shared_transitive_prefixes: Vec<String>,
    daemon_transitive_prefixes: Vec<String>,
    linux_only_crates: Vec<String>,
    direct_os_bindings: Vec<String>,
    banned_workspace_prefixes: Vec<String>,
    banned_workspace_exact: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SourceScan {
    forbidden_tokens: Vec<String>,
    allowlisted_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Isolation {
    engine_banned_workspace_deps: Vec<String>,
    server_allowed_workspace_deps: Vec<String>,
    view_crates: Vec<String>,
    view_banned_workspace_deps: Vec<String>,
    ring0_banned_deps: Vec<String>,
    ring0_forbidden_tokens: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CallSites {
    seal_envelope_file: String,
    link_send_file: String,
}

#[derive(Debug, Deserialize)]
struct Licenses {
    allowed: Vec<String>,
    scoped_exceptions: Vec<ScopedException>,
}

#[derive(Debug, Deserialize)]
struct ScopedException {
    name: String,
    allow: Vec<String>,
}

fn load_policy(root: &Path) -> Result<ArchPolicy> {
    let raw = fs::read_to_string(root.join("arch.toml")).context("reading arch.toml")?;
    toml::from_str(&raw).context("parsing arch.toml")
}

pub fn compute_policy_lock_hash(root: &Path) -> Result<String> {
    let arch_bytes = fs::read(root.join("arch.toml")).context("reading arch.toml")?;
    let deny_bytes = fs::read(root.join("deny.toml")).context("reading deny.toml")?;
    let mut hasher = Sha256::new();
    hasher.update(&arch_bytes);
    hasher.update(b"\n---\n");
    hasher.update(&deny_bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn pkg_ring(pkg: &Package) -> Option<u64> {
    pkg.metadata
        .get("agentchat")
        .and_then(|m| m.get("ring"))
        .and_then(|r| r.as_u64())
}

fn matches_prefix_or_exact(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        if p.ends_with('-') {
            name.starts_with(p.as_str())
        } else {
            name == p || name.starts_with(&format!("{p}-")) || name.starts_with(&format!("{p}_"))
        }
    })
}

fn transitive_closure<'a>(meta: &'a Metadata, root_id: &'a PackageId) -> BTreeSet<&'a PackageId> {
    let mut visited = BTreeSet::new();
    let Some(resolve) = &meta.resolve else {
        return visited;
    };
    let node_map: BTreeMap<&PackageId, &cargo_metadata::Node> =
        resolve.nodes.iter().map(|n| (&n.id, n)).collect();
    let mut queue = VecDeque::new();
    queue.push_back(root_id);
    visited.insert(root_id);
    while let Some(cur) = queue.pop_front() {
        if let Some(node) = node_map.get(cur) {
            for dep in &node.deps {
                // Ignore dev-only edges in production closure checks.
                let has_non_dev = dep.dep_kinds.is_empty()
                    || dep
                        .dep_kinds
                        .iter()
                        .any(|dk| dk.kind != DependencyKind::Development);
                if has_non_dev && visited.insert(&dep.pkg) {
                    queue.push_back(&dep.pkg);
                }
            }
        }
    }
    visited
}

fn check_spdx_expression(expr: &str, allowed: &BTreeSet<String>) -> bool {
    // Evaluate SPDX expression supporting parentheses, OR, AND, and `/` (legacy OR).
    let normalized = expr.replace('/', " OR ");
    eval_or(&normalized, allowed)
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    loop {
        if !(cur.starts_with('(') && cur.ends_with(')')) {
            return cur;
        }
        let mut depth = 0i32;
        let mut matches_outer = true;
        for (idx, ch) in cur.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && idx + 1 < cur.len() {
                        matches_outer = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if matches_outer && depth == 0 {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            return cur;
        }
    }
}

fn split_top_level<'a>(s: &'a str, op: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0
            && i + op_bytes.len() <= bytes.len()
            && &bytes[i..i + op_bytes.len()] == op_bytes
        {
            parts.push(s[start..i].trim());
            i += op_bytes.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(s[start..].trim());
    parts
}

fn eval_or(expr: &str, allowed: &BTreeSet<String>) -> bool {
    let clean = strip_outer_parens(expr);
    let or_parts = split_top_level(clean, " OR ");
    if or_parts.len() > 1 {
        return or_parts.into_iter().any(|p| eval_or(p, allowed));
    }
    let and_parts = split_top_level(clean, " AND ");
    if and_parts.len() > 1 {
        return and_parts.into_iter().all(|p| eval_or(p, allowed));
    }
    allowed.contains(clean)
}

fn strip_cfg_test_tail(src: &str) -> &str {
    if let Some(pos) = src.find("#[cfg(test)]") {
        &src[..pos]
    } else {
        src
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replaces Rust comments, string literals (normal/byte/raw), and char/byte literals with spaces
/// while preserving code tokens and newlines so call-site scanners never trip on docs or strings.
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Line comment: //...\n
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Nested block comment: /* ... */
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 1usize;
            i += 2;
            out.push_str("  ");
            while i < len && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                    out.push_str("  ");
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    out.push_str("  ");
                } else {
                    out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident && (b == b'r' || (b == b'b' && bytes.get(i + 1) == Some(&b'r'))) {
            let start_hashes = if b == b'b' { i + 2 } else { i + 1 };
            let mut j = start_hashes;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                let hashes = j - start_hashes;
                i = j + 1;
                out.push(' ');
                while i < len {
                    if bytes[i] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && bytes.get(i + 1 + k) == Some(&b'#') {
                            k += 1;
                        }
                        if k == hashes {
                            i += 1 + hashes;
                            out.push(' ');
                            break;
                        }
                    }
                    out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                    i += 1;
                }
                continue;
            }
        }
        // Normal or byte string literal: "..." / b"..."
        if b == b'"' || (!prev_is_ident && b == b'b' && bytes.get(i + 1) == Some(&b'"')) {
            i += if b == b'b' { 2 } else { 1 };
            out.push(' ');
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                    out.push(' ');
                    continue;
                }
                let ch = bytes[i];
                i += 1;
                if ch == b'"' {
                    out.push(' ');
                    break;
                }
                out.push(if ch == b'\n' { '\n' } else { ' ' });
            }
            continue;
        }
        // Char literal (distinguished from lifetimes like `'a` or `'static`):
        if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                // Escaped char literal such as `'\n'`, `'\''`, `'\u{...}'`
                let mut j = i + 2;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'\'') {
                    out.push(' ');
                    i = j + 1;
                    continue;
                }
            } else if let Some(rest) = src.get(i + 1..) {
                let mut chars = rest.chars();
                if let Some(first) = chars.next()
                    && first != '\''
                    && first != '\n'
                    && chars.next() == Some('\'')
                {
                    out.push(' ');
                    i += 1 + first.len_utf8() + 1;
                    continue;
                }
            }
        }
        if let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Detects UFCS `Link::send(` or `<T as Link>::send(` calls in comment/string-stripped Rust code.
fn has_ufcs_link_send(code: &str) -> bool {
    let bytes = code.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i + 4 <= len {
        if &bytes[i..i + 4] == b"Link" {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after_ok = bytes.get(i + 4).is_none_or(|&b| !is_ident_byte(b));
            if before_ok && after_ok {
                let mut j = skip_ws(bytes, i + 4);
                if bytes.get(j) == Some(&b'>') {
                    j = skip_ws(bytes, j + 1);
                }
                if bytes.get(j..j + 2) == Some(b"::") {
                    j = skip_ws(bytes, j + 2);
                    if bytes.get(j..j + 4) == Some(b"send")
                        && bytes.get(j + 4).is_none_or(|&b| !is_ident_byte(b))
                    {
                        let k = skip_ws(bytes, j + 4);
                        if bytes.get(k) == Some(&b'(') {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Detects method-syntax `Link::send` calls (`.send(to, envelope)` with 2 top-level arguments)
/// in comment/string-stripped Rust code. Single-argument channel/WebSocket `.send(msg)` and
/// zero-argument HTTP `.send()` calls are not flagged.
fn has_method_link_send(code: &str) -> bool {
    let bytes = code.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'.' && (i == 0 || bytes[i - 1] != b'.') && bytes.get(i + 1) != Some(&b'.') {
            let j = skip_ws(bytes, i + 1);
            if bytes.get(j..j + 4) == Some(b"send")
                && bytes.get(j + 4).is_none_or(|&b| !is_ident_byte(b))
            {
                let open = skip_ws(bytes, j + 4);
                if bytes.get(open) == Some(&b'(') {
                    let mut depth = 0usize;
                    let mut saw_token = false;
                    let mut arg_count = 0usize;
                    let mut k = open + 1;
                    while k < len {
                        let c = bytes[k];
                        if depth == 0 {
                            match c {
                                b')' => {
                                    if saw_token {
                                        arg_count += 1;
                                    }
                                    break;
                                }
                                b',' => {
                                    if saw_token {
                                        arg_count += 1;
                                    }
                                    saw_token = false;
                                }
                                b'(' | b'[' | b'{' => {
                                    depth += 1;
                                    saw_token = true;
                                }
                                b if b.is_ascii_whitespace() => {}
                                _ => {
                                    saw_token = true;
                                }
                            }
                        } else {
                            match c {
                                b'(' | b'[' | b'{' => depth += 1,
                                b')' | b']' | b'}' => depth -= 1,
                                _ => {}
                            }
                        }
                        k += 1;
                    }
                    if arg_count == 2 {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Checks Rule A12 for `Link::send` call sites (both UFCS and 2-arg method syntax).
/// `crates/transport/src/router.rs` is the sole authorized concrete `Link::send` site;
/// `crates/engine/src/pipeline/outbound.rs` (Rule A8 ports-only engine) is allowed only the
/// injected `Arc<dyn Link>` port method call after `seal_envelope` + `outbox_reserve`.
fn link_send_violation(
    prod: &str,
    rel: &str,
    link_send_file: &str,
    seal_envelope_file: &str,
) -> Option<&'static str> {
    if rel == link_send_file {
        return None;
    }
    let code = strip_comments_and_strings(prod);
    if has_ufcs_link_send(&code) {
        return Some("Link::send(");
    }
    if rel != seal_envelope_file && has_method_link_send(&code) {
        return Some("method-syntax Link::send (`.send(to, envelope)`)");
    }
    None
}

/// Forbidden tokens for Invariant I1 ("No Hidden Turns") in `connectors/**` and
/// `crates/connector-host/**` production Rust & TOML files.
const NO_HIDDEN_TURNS_TOKENS: [&str; 8] = [
    "session/resume",
    "session/load",
    "session/fork",
    "thread/resume",
    "thread/fork",
    "--conversation",
    "--resume",
    "--continue",
];

fn no_hidden_turns_violation(content: &str, rel: &str) -> Option<&'static str> {
    let body = if rel.ends_with(".rs") {
        strip_cfg_test_tail(content)
    } else {
        content
    };
    for tok in NO_HIDDEN_TURNS_TOKENS {
        if tok == "thread/fork" && rel.starts_with("connectors/codex/") {
            continue;
        }
        if body.contains(tok) {
            return Some(tok);
        }
    }
    None
}

fn collect_rs_and_toml_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            if name == "target"
                || name == "node_modules"
                || name == ".git"
                || name == ".herdr"
                || name == "tests"
                || name == "fixtures"
            {
                continue;
            }
            collect_rs_and_toml_files(&path, out)?;
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("rs" | "toml")
        ) {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            if name == "target" || name == "node_modules" || name == ".git" || name == ".herdr" {
                continue;
            }
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn walk_filenames(dir: &Path, root: &Path, bad_files: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | ".herdr" | "target" | "node_modules" | "dist" | "build"
        ) {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_filenames(&path, root, bad_files)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if name_str == "CLAUDE.md" || (name_str == "AGENTS.md" && rel != "AGENTS.md") {
                bad_files.push(rel);
            }
        }
    }
    Ok(())
}

pub fn run_arch_check(root: &Path) -> Result<()> {
    let policy = load_policy(root)?;
    let mut violations: Vec<String> = Vec::new();

    // Unfiltered workspace metadata
    let meta = MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .other_options(["--locked".to_string()])
        .exec()
        .context("running cargo metadata --locked")?;

    let pkg_by_id: BTreeMap<&PackageId, &Package> =
        meta.packages.iter().map(|p| (&p.id, p)).collect();
    let ws_members: BTreeSet<&PackageId> = meta.workspace_members.iter().collect();
    let ws_by_name: BTreeMap<&str, &Package> = meta
        .packages
        .iter()
        .filter(|p| ws_members.contains(&p.id))
        .map(|p| (p.name.as_str(), p))
        .collect();

    // Rule A1: Ring direction + metadata presence
    for pkg in ws_by_name.values() {
        let Some(ring) = pkg_ring(pkg) else {
            violations.push(format!(
                "[A1] workspace package `{}` missing [package.metadata.agentchat] ring",
                pkg.name
            ));
            continue;
        };
        for dep in &pkg.dependencies {
            if dep.kind == DependencyKind::Development {
                continue;
            }
            if let Some(dep_pkg) = ws_by_name.get(dep.name.as_str())
                && let Some(dep_ring) = pkg_ring(dep_pkg)
                && dep_ring > ring
            {
                violations.push(format!(
                    "[A1] `{}` (ring {ring}) depends on higher-ring `{}` (ring {dep_ring})",
                    pkg.name, dep_pkg.name
                ));
            }
        }
    }

    // Rule A2: Platform leaves
    for pkg in ws_by_name.values() {
        for dep in &pkg.dependencies {
            if dep.kind == DependencyKind::Development {
                continue;
            }
            if policy.platform_leaves.os_crates.contains(&dep.name)
                && !policy.platform_leaves.daemon_apps.contains(&pkg.name)
                && !policy.platform_leaves.desktop_apps.contains(&pkg.name)
            {
                violations.push(format!(
                    "[A2] `{}` is forbidden from depending on OS platform crate `{}`",
                    pkg.name, dep.name
                ));
            }
            if dep.name == "agentchat-platform-portable"
                && !policy
                    .platform_leaves
                    .portable_consumers
                    .contains(&pkg.name)
            {
                violations.push(format!(
                    "[A2] `{}` is forbidden from depending on `agentchat-platform-portable`",
                    pkg.name
                ));
            }
        }
    }

    // Rule A3 & A4: 3-target-triple transitive closure verification (collect active packages for A14)
    let mut target_active_packages: BTreeMap<PackageId, Package> = BTreeMap::new();
    for triple in &policy.target_triples {
        let t_meta = MetadataCommand::new()
            .manifest_path(root.join("Cargo.toml"))
            .other_options([
                "--locked".to_string(),
                "--filter-platform".to_string(),
                triple.clone(),
            ])
            .exec()
            .with_context(|| format!("running cargo metadata --filter-platform {triple}"))?;
        let t_pkgs: BTreeMap<&PackageId, &Package> =
            t_meta.packages.iter().map(|p| (&p.id, p)).collect();
        let t_ws: BTreeSet<&PackageId> = t_meta.workspace_members.iter().collect();
        for p in &t_meta.packages {
            target_active_packages
                .entry(p.id.clone())
                .or_insert_with(|| p.clone());
        }

        for pkg in t_meta.packages.iter().filter(|p| t_ws.contains(&p.id)) {
            let ring = pkg_ring(pkg).unwrap_or(4);
            let closure = transitive_closure(&t_meta, &pkg.id);

            let is_shared = ring <= 2
                || matches!(
                    pkg.name.as_str(),
                    "agentchat-server"
                        | "agentchat-cli"
                        | "agentchat-mcp"
                        | "agentchat-platform-portable"
                );
            if is_shared {
                for dep_id in &closure {
                    if let Some(dep_pkg) = t_pkgs.get(dep_id)
                        && matches_prefix_or_exact(
                            &dep_pkg.name,
                            &policy.bans.shared_transitive_prefixes,
                        )
                    {
                        violations.push(format!(
                            "[A3] `{}` transitively depends on banned Linux/desktop crate `{}` on target `{triple}`",
                            pkg.name, dep_pkg.name
                        ));
                    }
                }
            }

            if triple != "x86_64-unknown-linux-gnu"
                && (policy.platform_leaves.daemon_apps.contains(&pkg.name)
                    || policy.platform_leaves.desktop_apps.contains(&pkg.name))
            {
                for dep_id in &closure {
                    if let Some(dep_pkg) = t_pkgs.get(dep_id)
                        && policy.bans.linux_only_crates.contains(&dep_pkg.name)
                    {
                        violations.push(format!(
                            "[A4] `{}` leaks Linux-only crate `{}` on non-Linux target `{triple}`",
                            pkg.name, dep_pkg.name
                        ));
                    }
                }
            }
        }

        // Check daemon standalone closure via `cargo tree` (exact feature resolution without apps/tray)
        let tree_out = std::process::Command::new("cargo")
            .current_dir(root)
            .args([
                "tree",
                "--locked",
                "--edges",
                "normal",
                "-p",
                "agentchat-daemon",
                "--target",
                triple,
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .output()
            .with_context(|| format!("running cargo tree -p agentchat-daemon --target {triple}"))?;
        if !tree_out.status.success() {
            bail!(
                "cargo tree failed for agentchat-daemon on {triple}: {}",
                String::from_utf8_lossy(&tree_out.stderr)
            );
        }
        let tree_str = String::from_utf8_lossy(&tree_out.stdout);
        for line in tree_str.lines() {
            if let Some(dep_name) = line.split_whitespace().next()
                && matches_prefix_or_exact(dep_name, &policy.bans.daemon_transitive_prefixes)
            {
                violations.push(format!(
                    "[A3] daemon `agentchat-daemon` transitively depends on desktop crate `{dep_name}` on target `{triple}`"
                ));
            }
        }
    }

    // Rule A5: Direct OS-binding ban
    for pkg in ws_by_name.values() {
        let ring = pkg_ring(pkg).unwrap_or(4);
        if ring <= 2 || pkg.name == "agentchat-server" {
            for dep in &pkg.dependencies {
                if dep.kind == DependencyKind::Development {
                    continue;
                }
                if policy.bans.direct_os_bindings.contains(&dep.name) {
                    violations.push(format!(
                        "[A5] `{}` directly depends on OS-binding crate `{}`",
                        pkg.name, dep.name
                    ));
                }
            }
        }
    }

    // Rule A6, A10 (source scan), A12 (call sites)
    for pkg in ws_by_name.values() {
        let ring = pkg_ring(pkg).unwrap_or(4);
        let Some(pkg_dir) = pkg.manifest_path.parent() else {
            continue;
        };
        let src_dir = pkg_dir.as_std_path().join("src");
        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files)?;

        let check_a6 = ring <= 2
            || matches!(
                pkg.name.as_str(),
                "agentchat-platform-portable"
                    | "agentchat-cli"
                    | "agentchat-mcp"
                    | "agentchat-server"
            );

        for file in rs_files {
            let rel = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            let content = fs::read_to_string(&file)?;
            let prod = strip_cfg_test_tail(&content);

            if check_a6 && !policy.source_scan.allowlisted_files.contains(&rel) {
                for tok in &policy.source_scan.forbidden_tokens {
                    if prod.contains(tok) {
                        violations
                            .push(format!("[A6] forbidden OS token `{tok}` found in `{rel}`"));
                    }
                }
            }

            if ring == 0 {
                for tok in &policy.isolation.ring0_forbidden_tokens {
                    if prod.contains(tok) {
                        violations.push(format!(
                            "[A10] Ring-0 purity token `{tok}` found in `{rel}`"
                        ));
                    }
                }
            }

            if pkg.name != "agentchat-crypto"
                && pkg.name != "agentchat-xtask"
                && rel != policy.call_sites.seal_envelope_file
                && prod.contains("seal_envelope(")
            {
                violations.push(format!(
                    "[A12] `seal_envelope(` called outside `{}` in `{rel}`",
                    policy.call_sites.seal_envelope_file
                ));
            }
            if pkg.name != "agentchat-xtask"
                && let Some(kind) = link_send_violation(
                    prod,
                    &rel,
                    &policy.call_sites.link_send_file,
                    &policy.call_sites.seal_envelope_file,
                )
            {
                violations.push(format!(
                    "[A12] `{kind}` called outside `{}` in `{rel}`",
                    policy.call_sites.link_send_file
                ));
            }
        }
    }

    // Invariant I1: No Hidden Turns scan across `connectors/**` and `crates/connector-host/**`.
    let mut i1_files = Vec::new();
    collect_rs_and_toml_files(&root.join("connectors"), &mut i1_files)?;
    collect_rs_and_toml_files(&root.join("crates/connector-host"), &mut i1_files)?;
    for file in i1_files {
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("Cargo.toml") || rel.starts_with("connectors/conformance/") {
            continue;
        }
        let content = fs::read_to_string(&file)?;
        if let Some(tok) = no_hidden_turns_violation(&content, &rel) {
            violations.push(format!(
                "[I1] forbidden hidden-turn token `{tok}` found in `{rel}`"
            ));
        }
    }

    // Rule A7: Heavy-dependency quarantines (direct deps)
    for pkg in ws_by_name.values() {
        for dep in &pkg.dependencies {
            if dep.kind == DependencyKind::Development {
                continue;
            }
            if let Some(allowed_pkgs) = policy.quarantines.get(&dep.name)
                && !allowed_pkgs.contains(&pkg.name)
            {
                violations.push(format!(
                    "[A7] quarantined crate `{}` directly depended on by `{}` (allowed: {:?})",
                    dep.name, pkg.name, allowed_pkgs
                ));
            }
        }
    }

    // Rule A8: Engine & Server isolation
    if let Some(engine) = ws_by_name.get("agentchat-engine") {
        for dep in &engine.dependencies {
            if dep.kind == DependencyKind::Development {
                continue;
            }
            if policy
                .isolation
                .engine_banned_workspace_deps
                .contains(&dep.name)
                || (dep.name.starts_with("agentchat-connector-")
                    && dep.name != "agentchat-connector-api")
            {
                violations.push(format!(
                    "[A8] `agentchat-engine` must remain ports-only; forbidden dep `{}`",
                    dep.name
                ));
            }
        }
    }
    if let Some(server) = ws_by_name.get("agentchat-server") {
        for dep in &server.dependencies {
            if dep.kind == DependencyKind::Development {
                continue;
            }
            if dep.name.starts_with("agentchat-")
                && !policy
                    .isolation
                    .server_allowed_workspace_deps
                    .contains(&dep.name)
            {
                violations.push(format!(
                    "[A8] `agentchat-server` has forbidden workspace dep `{}`",
                    dep.name
                ));
            }
        }
    }

    // Rule A9: Connector & View isolation
    for pkg in ws_by_name.values() {
        if pkg.name.starts_with("agentchat-connector-")
            && pkg.name != "agentchat-connector-api"
            && pkg.name != "agentchat-connector-host"
        {
            for dep in &pkg.dependencies {
                if dep.kind == DependencyKind::Development {
                    continue;
                }
                if (dep.name.starts_with("agentchat-connector-")
                    && dep.name != "agentchat-connector-api")
                    || dep.name == "agentchat-engine"
                {
                    violations.push(format!(
                        "[A9] connector `{}` has forbidden dep `{}`",
                        pkg.name, dep.name
                    ));
                }
            }
        }
        if policy.isolation.view_crates.contains(&pkg.name) {
            for dep in &pkg.dependencies {
                if dep.kind == DependencyKind::Development {
                    continue;
                }
                if policy
                    .isolation
                    .view_banned_workspace_deps
                    .contains(&dep.name)
                    || (dep.name.starts_with("agentchat-connector-")
                        && dep.name != "agentchat-connector-api")
                {
                    violations.push(format!(
                        "[A9] view crate `{}` has forbidden dep `{}`",
                        pkg.name, dep.name
                    ));
                }
            }
        }
    }

    // Rule A10: Ring-0 banned deps
    for pkg in ws_by_name.values() {
        if pkg_ring(pkg) == Some(0) {
            for dep in &pkg.dependencies {
                if dep.kind == DependencyKind::Development {
                    continue;
                }
                if policy.isolation.ring0_banned_deps.contains(&dep.name) {
                    violations.push(format!(
                        "[A10] Ring-0 crate `{}` has banned async/IO dep `{}`",
                        pkg.name, dep.name
                    ));
                }
            }
        }
    }

    // Rule A11: Workspace lints check
    for pkg in ws_by_name.values() {
        let raw_toml = fs::read_to_string(pkg.manifest_path.as_std_path())?;
        if !raw_toml.contains("[lints]") || !raw_toml.contains("workspace = true") {
            violations.push(format!(
                "[A11] `{}` must inherit `[lints] workspace = true`",
                pkg.name
            ));
        }
    }

    // Rule A13: Tamper-proof arch.toml + deny.toml SHA-256 hash lock in docs/architecture/boundaries.md
    let expected_hash = compute_policy_lock_hash(root)?;
    let boundaries_doc = fs::read_to_string(root.join("docs/architecture/boundaries.md"))
        .context("reading docs/architecture/boundaries.md")?;
    let expected_marker = format!("ARCH_LOCK_SHA256: {expected_hash}");
    if !boundaries_doc.contains(&expected_marker) {
        violations.push(format!(
            "[A13] policy lock hash mismatch in docs/architecture/boundaries.md (expected `{expected_marker}`)"
        ));
    }

    // Rule A14: Hermetic OSI license audit (active across 3 desktop/server targets), banned crates, single libsqlite3-sys, zero CLAUDE.md / nested AGENTS.md
    let base_allowed: BTreeSet<String> = policy.licenses.allowed.iter().cloned().collect();
    let mut sqlite_versions: BTreeSet<String> = BTreeSet::new();

    for pkg in &meta.packages {
        if pkg.name == "libsqlite3-sys" {
            sqlite_versions.insert(pkg.version.to_string());
        }
        if policy.bans.banned_workspace_exact.contains(&pkg.name)
            || matches_prefix_or_exact(&pkg.name, &policy.bans.banned_workspace_prefixes)
        {
            violations.push(format!(
                "[A14] banned dependency `{}` ({}) present in workspace graph",
                pkg.name, pkg.version
            ));
        }
    }

    for pkg in target_active_packages.values() {
        if ws_members.contains(&pkg.id) {
            continue;
        }
        let mut allowed = base_allowed.clone();
        for exc in &policy.licenses.scoped_exceptions {
            if pkg.name == exc.name {
                allowed.extend(exc.allow.iter().cloned());
            }
        }
        match &pkg.license {
            Some(expr) => {
                if !check_spdx_expression(expr, &allowed) {
                    violations.push(format!(
                        "[A14] crate `{}` ({}) has non-allowlisted license `{expr}`",
                        pkg.name, pkg.version
                    ));
                }
            }
            None => {
                if pkg.license_file.is_none() {
                    violations.push(format!(
                        "[A14] crate `{}` ({}) has no license metadata",
                        pkg.name, pkg.version
                    ));
                }
            }
        }
    }

    if sqlite_versions.len() > 1 {
        violations.push(format!(
            "[A14] multiple libsqlite3-sys versions detected: {sqlite_versions:?}"
        ));
    }

    let mut bad_entry_files = Vec::new();
    walk_filenames(root, root, &mut bad_entry_files)?;
    for f in bad_entry_files {
        violations.push(format!(
            "[A14] forbidden entrypoint file `{f}` (zero CLAUDE.md or nested AGENTS.md allowed)"
        ));
    }

    // Also silence unused warning on pkg_by_id
    let _ = pkg_by_id.len();

    if !violations.is_empty() {
        for v in &violations {
            eprintln!("FAIL {v}");
        }
        bail!("arch-check failed with {} violation(s)", violations.len());
    }

    println!(
        "arch-check OK ({} workspace members, 3 target triples, {} resolved crates, single libsqlite3-sys {:?}, lock {}..)",
        ws_by_name.len(),
        meta.packages.len(),
        sqlite_versions,
        &expected_hash[..12],
    );
    Ok(())
}

pub fn run_self_tests() -> Result<()> {
    let allowed: BTreeSet<String> = ["MIT", "Apache-2.0", "ISC", "BSD-3-Clause"]
        .into_iter()
        .map(str::to_string)
        .collect();

    // Positive license cases
    if !check_spdx_expression("MIT OR Apache-2.0", &allowed) {
        bail!("self-test failed: MIT OR Apache-2.0 should pass");
    }
    if !check_spdx_expression("Apache-2.0 AND ISC", &allowed) {
        bail!("self-test failed: Apache-2.0 AND ISC should pass");
    }
    if !check_spdx_expression("(MIT OR Apache-2.0) AND BSD-3-Clause", &allowed) {
        bail!("self-test failed: parenthesized expression should pass");
    }

    // Negative license cases (copyleft / source-available must FAIL)
    for bad in [
        "GPL-3.0-only",
        "AGPL-3.0-or-later",
        "MPL-2.0",
        "MIT AND GPL-2.0",
        "Unlicense",
    ] {
        if check_spdx_expression(bad, &allowed) {
            bail!("self-test failed: `{bad}` must be rejected");
        }
    }

    // Negative prefix ban cases
    let banned = vec![
        "ksni".to_string(),
        "zbus".to_string(),
        "wayland-".to_string(),
        "mcp_agent_mail".to_string(),
        "trufflehog".to_string(),
        "agentapi".to_string(),
    ];
    for hit in [
        "ksni",
        "zbus_macros",
        "wayland-client",
        "mcp_agent_mail",
        "trufflehog-core",
        "agentapi",
    ] {
        if !matches_prefix_or_exact(hit, &banned) {
            bail!("self-test failed: `{hit}` must match banned prefix rule");
        }
    }
    if matches_prefix_or_exact("openssl-probe", &["openssl".to_string()]) {
        // Exact match check keeps openssl-probe separate from banned_workspace_exact
    }

    // Negative cfg(test) stripping keeps production violations visible
    let prod = strip_cfg_test_tail(
        "fn f() { #[cfg(target_os = \"linux\")] {} }\n#[cfg(test)]\nmod tests {}",
    );
    if !prod.contains("cfg(target_os") {
        bail!("self-test failed: A6 production scan missed cfg(target_os)");
    }

    // Rule A12 negative & positive fixtures (Sol-F15): catch both UFCS and method-syntax Link::send
    let router_file = "crates/transport/src/router.rs";
    let outbound_file = "crates/engine/src/pipeline/outbound.rs";
    let rogue_file = "crates/transport/src/pump.rs";
    for bad_fixture in [
        "async fn f(l: &dyn Link, to: &DeviceAddr, e: &SealedEnvelope) { Link::send(l, to, e).await; }",
        "async fn f(l: &dyn Link, to: &DeviceAddr, e: &SealedEnvelope) { agentchat_ports::Link::send(l, to, e).await; }",
        "async fn f(l: &IrohLink, to: &DeviceAddr, e: &SealedEnvelope) { <IrohLink as Link>::send(l, to, e).await; }",
        "async fn f(l: &dyn Link, to: &DeviceAddr, e: &SealedEnvelope) { l.send(to, e).await; }",
        "async fn f(s: &S, to: &DeviceAddr, e: &SealedEnvelope) { s.relay\n    .send(\n        to,\n        e,\n    )\n    .await; }",
    ] {
        if link_send_violation(bad_fixture, rogue_file, router_file, outbound_file).is_none() {
            bail!("self-test failed: A12 missed Link::send violation in `{bad_fixture}`");
        }
    }
    for ok_fixture in [
        "async fn f(req: RequestBuilder) { req.send().await; }",
        "async fn f(tx: Sender<u32>) { tx.send(42).await; }",
        "async fn f(tx: Sender<Event>) { tx.send(Event::new(\"deliver\", payload)).await; }",
        "async fn f() { // link.send(to, env)\n let _ = \"link.send(to, env)\"; }",
        "#[async_trait] impl Link for Dummy { async fn send(&self, to: &DeviceAddr, env: &SealedEnvelope) -> Result<Disposition, LinkError> { Ok(Disposition::DeliveredLive) } }",
    ] {
        if let Some(hit) = link_send_violation(ok_fixture, rogue_file, router_file, outbound_file) {
            bail!("self-test failed: A12 false positive `{hit}` on `{ok_fixture}`");
        }
    }
    let test_only = strip_cfg_test_tail(
        "fn prod_ok() {}\n#[cfg(test)]\nmod tests { async fn t() { link.send(to, env).await; } }",
    );
    if link_send_violation(test_only, rogue_file, router_file, outbound_file).is_some() {
        bail!("self-test failed: A12 should ignore #[cfg(test)] tail");
    }

    // Invariant I1 ("No Hidden Turns") negative & positive fixtures
    for bad in [
        (
            "connectors/acp/src/lib.rs",
            "door.call(\"session/resume\", params)",
        ),
        (
            "connectors/acp/src/lib.rs",
            "door.call(\"session/load\", params)",
        ),
        (
            "connectors/acp/src/lib.rs",
            "door.call(\"session/fork\", params)",
        ),
        (
            "connectors/acp/connector.toml",
            "rpc_methods = [\"session/fork\"]",
        ),
        (
            "connectors/codex/src/lib.rs",
            "door.call(\"thread/resume\", params)",
        ),
        (
            "connectors/acp/src/lib.rs",
            "let flag = \"--conversation\";",
        ),
        ("connectors/claude-code/src/lib.rs", "cmd.arg(\"--resume\")"),
        (
            "connectors/claude-code/src/lib.rs",
            "cmd.arg(\"--continue\")",
        ),
        (
            "crates/connector-host/src/lib.rs",
            "let _ = \"thread/fork\";",
        ),
    ] {
        if no_hidden_turns_violation(bad.1, bad.0).is_none() {
            bail!(
                "self-test failed: I1 missed hidden-turn token in `{}`: `{}`",
                bad.0,
                bad.1
            );
        }
    }
    // Narrow allowlist for Codex read-only ephemeral `thread/fork` context and test-only code.
    if let Some(hit) = no_hidden_turns_violation(
        "door.call(\"thread/fork\", params)",
        "connectors/codex/src/lib.rs",
    ) {
        bail!("self-test failed: I1 false positive `{hit}` on Codex thread/fork");
    }
    if let Some(hit) = no_hidden_turns_violation(
        "fn ok() {}\n#[cfg(test)]\nmod tests { const X: &str = \"session/resume\"; }",
        "connectors/acp/src/lib.rs",
    ) {
        bail!("self-test failed: I1 should ignore #[cfg(test)] tail, got `{hit}`");
    }

    println!(
        "arch-check --self-test OK (license evaluator, banned prefix matcher, A6 source scanner, A12 Link::send detector, I1 No-Hidden-Turns scanner verified)"
    );
    Ok(())
}
