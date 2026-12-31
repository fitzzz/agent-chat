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
    seal_blob_part_file: String,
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
        if let Some(prefix) = p.strip_suffix('*') {
            name.starts_with(prefix)
        } else if p.ends_with('-') {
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

/// Removes only `#[cfg(test)]`-gated items (functions, modules, impl blocks, statements),
/// preserving all production code that follows an earlier test-only helper (TC-48).
fn strip_cfg_test_items(src: &str) -> String {
    // Use comment/string-stripped mirror of equal byte length? Since `strip_comments_and_strings`
    // may shorten escape sequences, scan directly with lightweight comment/string skipping.
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    let advance_non_code = |mut idx: usize| -> Option<usize> {
        let b = bytes[idx];
        // Line comment
        if b == b'/' && bytes.get(idx + 1) == Some(&b'/') {
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            return Some(idx);
        }
        // Block comment
        if b == b'/' && bytes.get(idx + 1) == Some(&b'*') {
            let mut depth = 1usize;
            idx += 2;
            while idx < len && depth > 0 {
                if bytes[idx] == b'/' && bytes.get(idx + 1) == Some(&b'*') {
                    depth += 1;
                    idx += 2;
                } else if bytes[idx] == b'*' && bytes.get(idx + 1) == Some(&b'/') {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            return Some(idx);
        }
        // Raw string literal r"..." / br#"..."#
        let prev_is_ident = idx > 0 && is_ident_byte(bytes[idx - 1]);
        if !prev_is_ident && (b == b'r' || (b == b'b' && bytes.get(idx + 1) == Some(&b'r'))) {
            let start_hashes = if b == b'b' { idx + 2 } else { idx + 1 };
            let mut j = start_hashes;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                let hashes = j - start_hashes;
                idx = j + 1;
                while idx < len {
                    if bytes[idx] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && bytes.get(idx + 1 + k) == Some(&b'#') {
                            k += 1;
                        }
                        if k == hashes {
                            return Some(idx + 1 + hashes);
                        }
                    }
                    idx += 1;
                }
                return Some(len);
            }
        }
        // Normal or byte string literal
        if b == b'"' || (!prev_is_ident && b == b'b' && bytes.get(idx + 1) == Some(&b'"')) {
            idx += if b == b'b' { 2 } else { 1 };
            while idx < len {
                if bytes[idx] == b'\\' {
                    idx = (idx + 2).min(len);
                    continue;
                }
                let ch = bytes[idx];
                idx += 1;
                if ch == b'"' {
                    break;
                }
            }
            return Some(idx);
        }
        // Char literal (not lifetime)
        if b == b'\'' {
            if bytes.get(idx + 1) == Some(&b'\\') {
                let mut j = idx + 2;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'\'') {
                    return Some(j + 1);
                }
            } else if let Some(rest) = src.get(idx + 1..) {
                let mut chars = rest.chars();
                if let Some(first) = chars.next()
                    && first != '\''
                    && first != '\n'
                    && chars.next() == Some('\'')
                {
                    return Some(idx + 1 + first.len_utf8() + 1);
                }
            }
        }
        None
    };

    while i < len {
        // Copy comments and strings verbatim (so `#[cfg(test)]` inside a comment/string never triggers).
        if let Some(next_i) = advance_non_code(i) {
            out.push_str(&src[i..next_i]);
            i = next_i;
            continue;
        }
        if bytes[i..].starts_with(b"#[cfg(test)]") {
            let mut j = i + b"#[cfg(test)]".len();
            // Skip whitespace, comments, and stacked attributes before the gated item.
            while j < len {
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len
                    && let Some(next_j) = advance_non_code(j)
                {
                    j = next_j;
                    continue;
                }
                if bytes[j..].starts_with(b"#[") {
                    let mut adepth = 0usize;
                    while j < len {
                        if let Some(next_j) = advance_non_code(j) {
                            j = next_j;
                            continue;
                        }
                        match bytes[j] {
                            b'[' => adepth += 1,
                            b']' => {
                                adepth = adepth.saturating_sub(1);
                                j += 1;
                                if adepth == 0 {
                                    break;
                                }
                                continue;
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    continue;
                }
                break;
            }
            // Skip through the gated item's balanced `{ ... }` body or terminating `;`.
            let mut brace_depth = 0usize;
            let mut saw_brace = false;
            while j < len {
                if let Some(next_j) = advance_non_code(j) {
                    j = next_j;
                    continue;
                }
                match bytes[j] {
                    b'{' => {
                        brace_depth += 1;
                        saw_brace = true;
                    }
                    b'}' => {
                        brace_depth = brace_depth.saturating_sub(1);
                        if saw_brace && brace_depth == 0 {
                            j += 1;
                            break;
                        }
                    }
                    b';' if !saw_brace => {
                        j += 1;
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
            out.push('\n');
            i = j;
            continue;
        }
        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn check_a2_os_dep(
    pkg_name: &str,
    dep_name: &str,
    dep_target: Option<&str>,
    dep_features: &[String],
    leaves: &PlatformLeaves,
) -> Option<String> {
    if !leaves.os_crates.iter().any(|c| c == dep_name) {
        return None;
    }
    let is_daemon = leaves.daemon_apps.iter().any(|a| a == pkg_name);
    let is_desktop = leaves.desktop_apps.iter().any(|a| a == pkg_name);
    if !is_daemon && !is_desktop {
        return Some(format!(
            "[A2] `{pkg_name}` is forbidden from depending on OS platform crate `{dep_name}`"
        ));
    }
    let expected_os = match dep_name {
        "agentchat-platform-linux" => "target_os = \"linux\"",
        "agentchat-platform-macos" => "target_os = \"macos\"",
        "agentchat-platform-windows" => "target_os = \"windows\"",
        _ => "",
    };
    if !expected_os.is_empty() && !dep_target.is_some_and(|t| t.contains(expected_os)) {
        return Some(format!(
            "[A2] `{pkg_name}` depends on `{dep_name}` without target predicate `{expected_os}` (got {dep_target:?})"
        ));
    }
    let expected_feature = if is_daemon { "daemon" } else { "desktop" };
    if !dep_features.iter().any(|f| f == expected_feature) {
        return Some(format!(
            "[A2] `{pkg_name}` depends on `{dep_name}` without required `{expected_feature}` feature"
        ));
    }
    if is_daemon && dep_features.iter().any(|f| f == "desktop") {
        return Some(format!(
            "[A2] daemon `{pkg_name}` must not enable `desktop` feature on `{dep_name}`"
        ));
    }
    None
}

fn check_a11_manifest(pkg_name: &str, raw_toml: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let doc: toml::Value = match toml::from_str(raw_toml) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("[A11] `{pkg_name}` Cargo.toml parse error: {err}"));
            return violations;
        }
    };
    let inherits_lints = doc
        .get("lints")
        .and_then(|l| l.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true);
    if !inherits_lints {
        violations.push(format!(
            "[A11] `{pkg_name}` must inherit `[lints] workspace = true`"
        ));
    }
    let mut check_dep_table = |section: &str, table: &toml::map::Map<String, toml::Value>| {
        for (dep_name, spec) in table {
            let has_local_version = match spec {
                toml::Value::String(_) => true,
                toml::Value::Table(t) => t.contains_key("version") && !t.contains_key("path"),
                _ => false,
            };
            if has_local_version {
                violations.push(format!(
                    "[A11] `{pkg_name}` declares local version for `{dep_name}` in `[{section}]`; centralize in root [workspace.dependencies]"
                ));
            }
        }
    };
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = doc.get(section).and_then(toml::Value::as_table) {
            check_dep_table(section, table);
        }
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for (target_cfg, target_val) in targets {
            if let Some(target_tbl) = target_val.as_table() {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(table) = target_tbl.get(section).and_then(toml::Value::as_table) {
                        check_dep_table(&format!("target.{target_cfg}.{section}"), table);
                    }
                }
            }
        }
    }
    violations
}

fn check_a14_license(
    pkg_name: &str,
    pkg_version: &str,
    license: Option<&str>,
    license_file: Option<&str>,
    base_allowed: &BTreeSet<String>,
    scoped_exceptions: &[ScopedException],
) -> Option<String> {
    let mut allowed = base_allowed.clone();
    for exc in scoped_exceptions {
        if pkg_name == exc.name {
            allowed.extend(exc.allow.iter().cloned());
        }
    }
    match license {
        Some(expr) => {
            if !check_spdx_expression(expr, &allowed) {
                return Some(format!(
                    "[A14] crate `{pkg_name}` ({pkg_version}) has non-allowlisted license `{expr}`"
                ));
            }
        }
        None => {
            if let Some(lf) = license_file {
                if !allowed.contains("LICENSE-FILE") {
                    return Some(format!(
                        "[A14] crate `{pkg_name}` ({pkg_version}) relies on unchecked license-file `{lf}` without SPDX expression or reviewed exception"
                    ));
                }
            } else {
                return Some(format!(
                    "[A14] crate `{pkg_name}` ({pkg_version}) has no license metadata"
                ));
            }
        }
    }
    None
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

/// Checks Rule A12 for `seal_blob_part(` call sites (outside `agentchat-crypto`,
/// `agentchat-xtask`, and `seal_blob_part_file`).
fn seal_blob_part_violation(
    prod: &str,
    pkg_name: &str,
    rel: &str,
    seal_blob_part_file: &str,
) -> bool {
    if pkg_name == "agentchat-crypto" || pkg_name == "agentchat-xtask" || rel == seal_blob_part_file
    {
        return false;
    }
    let code = strip_comments_and_strings(prod);
    let bytes = code.as_bytes();
    let needle = b"seal_blob_part";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after_ok = bytes
                .get(i + needle.len())
                .is_none_or(|&b| !is_ident_byte(b));
            if before_ok && after_ok {
                let k = skip_ws(bytes, i + needle.len());
                if bytes.get(k) == Some(&b'(') {
                    return true;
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
    let stripped;
    let body = if rel.ends_with(".rs") {
        stripped = strip_cfg_test_items(content);
        stripped.as_str()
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

    // Rule A2: Platform leaves (including target predicate and daemon/desktop feature validation)
    for pkg in ws_by_name.values() {
        for dep in &pkg.dependencies {
            if dep.kind == DependencyKind::Development {
                continue;
            }
            let target_str = dep.target.as_ref().map(ToString::to_string);
            if let Some(v) = check_a2_os_dep(
                &pkg.name,
                &dep.name,
                target_str.as_deref(),
                &dep.features,
                &policy.platform_leaves,
            ) {
                violations.push(v);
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

    // Rule A3 & A4: 3-target-triple transitive closure verification (collect active packages
    // including optional features such as server redis/reverb for A14 license & ban audits)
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
        // TC-56: also collect all-features packages per target triple so optional server features
        // (e.g. redis/reverb) are covered by A14 license and banned-crate audits.
        let t_all_meta = MetadataCommand::new()
            .manifest_path(root.join("Cargo.toml"))
            .other_options([
                "--locked".to_string(),
                "--all-features".to_string(),
                "--filter-platform".to_string(),
                triple.clone(),
            ])
            .exec()
            .with_context(|| {
                format!("running cargo metadata --locked --all-features --filter-platform {triple}")
            })?;
        for p in &t_all_meta.packages {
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
            )
            || policy.platform_leaves.daemon_apps.contains(&pkg.name)
            || policy.platform_leaves.desktop_apps.contains(&pkg.name);

        for file in rs_files {
            let rel = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            let content = fs::read_to_string(&file)?;
            let prod = strip_cfg_test_items(&content);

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
            if seal_blob_part_violation(
                &prod,
                &pkg.name,
                &rel,
                &policy.call_sites.seal_blob_part_file,
            ) {
                violations.push(format!(
                    "[A12] `seal_blob_part(` called outside `{}` in `{rel}`",
                    policy.call_sites.seal_blob_part_file
                ));
            }
            if pkg.name != "agentchat-xtask"
                && let Some(kind) = link_send_violation(
                    &prod,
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

    // Rule A11: Workspace lints and centralized workspace.dependencies check (parsed TOML)
    for pkg in ws_by_name.values() {
        let raw_toml = fs::read_to_string(pkg.manifest_path.as_std_path())?;
        violations.extend(check_a11_manifest(&pkg.name, &raw_toml));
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
        if policy.bans.banned_workspace_exact.contains(&pkg.name)
            || matches_prefix_or_exact(&pkg.name, &policy.bans.banned_workspace_prefixes)
        {
            violations.push(format!(
                "[A14] banned dependency `{}` ({}) present in target/all-features graph",
                pkg.name, pkg.version
            ));
        }
        if ws_members.contains(&pkg.id) {
            continue;
        }
        if let Some(v) = check_a14_license(
            &pkg.name,
            &pkg.version.to_string(),
            pkg.license.as_deref(),
            pkg.license_file.as_ref().map(|p| p.as_str()),
            &base_allowed,
            &policy.licenses.scoped_exceptions,
        ) {
            violations.push(v);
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

    // Negative prefix/wildcard ban cases (TC-51: gtk* covers gtk4/gtk4-sys/gtk4-layer-shell)
    let banned = vec![
        "ksni".to_string(),
        "zbus".to_string(),
        "wayland-".to_string(),
        "gtk*".to_string(),
        "mcp_agent_mail".to_string(),
        "trufflehog".to_string(),
        "agentapi".to_string(),
    ];
    for hit in [
        "ksni",
        "zbus_macros",
        "wayland-client",
        "gtk",
        "gtk4",
        "gtk4-sys",
        "gtk4-layer-shell",
        "mcp_agent_mail",
        "trufflehog-core",
        "agentapi",
    ] {
        if !matches_prefix_or_exact(hit, &banned) {
            bail!("self-test failed: `{hit}` must match banned prefix rule");
        }
    }
    if matches_prefix_or_exact("openssl-probe", &["openssl-sys".to_string()]) {
        bail!("self-test failed: unrelated openssl-probe should not match openssl-sys");
    }

    // TC-48: #[cfg(test)] helper BEFORE production code must not hide later violations!
    let prod_after_test_helper = strip_cfg_test_items(
        "#[cfg(test)]\nfn test_only_helper() { let _ = cfg!(unix); }\nfn prod_fn() { #[cfg(target_os = \"linux\")] {} }\n#[cfg(test)]\nmod tests { fn hidden() { std::os::unix(); } }",
    );
    if !prod_after_test_helper.contains("cfg(target_os") {
        bail!(
            "self-test failed: A6 production scan missed cfg(target_os) after earlier #[cfg(test)] helper"
        );
    }
    if prod_after_test_helper.contains("std::os::") {
        bail!("self-test failed: trailing #[cfg(test)] mod should be stripped");
    }

    // TC-50: A2 OS platform crate target & feature enforcement
    let leaves = PlatformLeaves {
        daemon_apps: vec!["agentchat-daemon".into()],
        desktop_apps: vec!["agentchat-tray".into()],
        portable_consumers: vec![],
        os_crates: vec![
            "agentchat-platform-linux".into(),
            "agentchat-platform-windows".into(),
        ],
    };
    if check_a2_os_dep(
        "agentchat-daemon",
        "agentchat-platform-windows",
        None,
        &["daemon".into()],
        &leaves,
    )
    .is_none()
    {
        bail!("self-test failed: A2 missed unconditional OS platform dependency");
    }
    if check_a2_os_dep(
        "agentchat-daemon",
        "agentchat-platform-linux",
        Some("cfg(target_os = \"linux\")"),
        &[],
        &leaves,
    )
    .is_none()
    {
        bail!("self-test failed: A2 missed missing `daemon` feature on platform-linux");
    }
    if check_a2_os_dep(
        "agentchat-daemon",
        "agentchat-platform-linux",
        Some("cfg(target_os = \"linux\")"),
        &["daemon".into()],
        &leaves,
    )
    .is_some()
    {
        bail!("self-test failed: A2 false positive on valid target-gated daemon dependency");
    }

    // TC-52: A11 parsed TOML checks (empty [lints] with package.version.workspace, local version)
    let bad_lints = r#"
[package]
name = "demo"
version.workspace = true
[lints]
"#;
    if check_a11_manifest("demo", bad_lints).is_empty() {
        bail!("self-test failed: A11 missed missing [lints] workspace = true");
    }
    let bad_local_ver = r#"
[package]
name = "demo"
[lints]
workspace = true
[target.'cfg(unix)'.dependencies]
gtk4 = { version = "0.11", optional = true }
"#;
    if check_a11_manifest("demo", bad_local_ver).is_empty() {
        bail!("self-test failed: A11 missed target-specific local version declaration");
    }

    // TC-54: A14 must reject unchecked license-file without SPDX expression or reviewed exception
    if check_a14_license(
        "opaque-crate",
        "1.0.0",
        None,
        Some("LICENSE"),
        &allowed,
        &[],
    )
    .is_none()
    {
        bail!("self-test failed: A14 accepted unchecked license-file");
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
    let test_only = strip_cfg_test_items(
        "fn prod_ok() {}\n#[cfg(test)]\nmod tests { async fn t() { link.send(to, env).await; } }",
    );
    if link_send_violation(&test_only, rogue_file, router_file, outbound_file).is_some() {
        bail!("self-test failed: A12 should ignore #[cfg(test)] mod");
    }
    let helper_then_bad = strip_cfg_test_items(
        "#[cfg(test)]\nfn test_helper() {}\nasync fn prod_bad(l: &dyn Link, to: &DeviceAddr, e: &SealedEnvelope) { l.send(to, e).await; }",
    );
    if link_send_violation(&helper_then_bad, rogue_file, router_file, outbound_file).is_none() {
        bail!("self-test failed: A12 missed Link::send after earlier #[cfg(test)] helper");
    }

    // Rule A12 negative & positive fixtures for seal_blob_part_file (ICR ATTACH-001)
    let blob_outbound_file = "crates/engine/src/attachments/outbound.rs";
    for bad_blob in [
        "fn f() { seal_blob_part(&k, &l, 0, b); }",
        "fn f() { agentchat_crypto::seal_blob_part (&k, &l, 0, b); }",
    ] {
        if !seal_blob_part_violation(
            bad_blob,
            "agentchat-engine",
            "crates/engine/src/ask.rs",
            blob_outbound_file,
        ) {
            bail!("self-test failed: A12 missed seal_blob_part violation in `{bad_blob}`");
        }
    }
    if seal_blob_part_violation(
        "fn f() { seal_blob_part(&k, &l, 0, b); }",
        "agentchat-engine",
        blob_outbound_file,
        blob_outbound_file,
    ) {
        bail!("self-test failed: A12 rejected authorized seal_blob_part_file");
    }
    if seal_blob_part_violation(
        "fn f() { seal_blob_part(&k, &l, 0, b); }",
        "agentchat-crypto",
        "crates/crypto/src/blob.rs",
        blob_outbound_file,
    ) {
        bail!("self-test failed: A12 rejected agentchat-crypto definition");
    }
    if seal_blob_part_violation(
        "fn f() { // seal_blob_part(&k, &l, 0, b)\n let _ = \"seal_blob_part(\"; }",
        "agentchat-engine",
        "crates/engine/src/ask.rs",
        blob_outbound_file,
    ) {
        bail!("self-test failed: A12 false positive on comment/string seal_blob_part");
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
