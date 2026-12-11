#!/usr/bin/env node
// Architecture-boundary, Linux-leakage, banned-dependency, and OSI-license audit script.
// Standard-library Node only (zero external dependencies). Wired into `mise run arch:check` / `verify`.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

const ROOT = process.cwd();

const LINUX_AND_DESKTOP_BANS = [
  'ksni',
  'notify-rust',
  'zbus',
  'dbus',
  'libdbus-sys',
  'nix',
  'secret-service',
  'zbus-secret-service-keyring-store',
  'libsystemd',
  'sd-notify',
  'wayland-',
  'x11',
  'x11rb',
  'xcb',
  'gtk',
  'gtk4',
  'gdk',
  'gdk4',
  'pango',
  'cairo',
  'graphene',
  'glib',
  'gio',
  'gobject',
  'ashpd',
  'libappindicator',
  'objc2-app-kit',
  'objc2-user-notifications',
  'winrt-',
  'landlock',
];

const DAEMON_DESKTOP_BANS = [
  'ksni',
  'notify-rust',
  'wayland-',
  'x11',
  'x11rb',
  'gtk',
  'gtk4',
  'gdk',
  'gdk4',
  'pango',
  'cairo',
  'graphene',
  'glib',
  'gio',
  'gobject',
  'ashpd',
];

const ALLOWED_REGISTRY_SOURCES = new Set([
  'registry+https://github.com/rust-lang/crates.io-index',
]);

const BANNED_PREFIXES = [
  'mcp_agent_mail',
  'trufflehog',
  'agentapi',
  'native-tls',
  'nucleo',
  'notify-rust',
];

const BANNED_EXACT = new Set(['openssl', 'openssl-sys']);

const ALLOWED_LICENSES = new Set([
  'MIT',
  'MIT-0',
  'Apache-2.0',
  'Apache-2.0 WITH LLVM-exception',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'Zlib',
  'CC0-1.0',
  'BSL-1.0',
  'Unicode-3.0',
  'CDLA-Permissive-2.0',
]);

const SCOPED_LICENSE_EXCEPTIONS = new Map([['ksni', new Set(['Unlicense'])]]);

function matchesPattern(name, patterns) {
  return patterns.some((p) =>
    p.endsWith('-')
      ? name.startsWith(p)
      : name === p || name.startsWith(`${p}-`) || name.startsWith(`${p}_`)
  );
}

function stripOuterParens(s) {
  let cur = s.trim();
  while (cur.startsWith('(') && cur.endsWith(')')) {
    let depth = 0;
    let outer = true;
    for (let i = 0; i < cur.length; i += 1) {
      if (cur[i] === '(') depth += 1;
      else if (cur[i] === ')') {
        depth -= 1;
        if (depth === 0 && i + 1 < cur.length) {
          outer = false;
          break;
        }
      }
    }
    if (outer && depth === 0) cur = cur.slice(1, -1).trim();
    else break;
  }
  return cur;
}

function splitTopLevel(s, op) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '(') depth += 1;
    else if (s[i] === ')') depth -= 1;
    if (depth === 0 && s.slice(i, i + op.length) === op) {
      parts.push(s.slice(start, i).trim());
      i += op.length - 1;
      start = i + 1;
    }
  }
  parts.push(s.slice(start).trim());
  return parts;
}

function spdxAllowed(expr, allowed) {
  const norm = expr.replaceAll('/', ' OR ');
  const evalExpr = (raw) => {
    const clean = stripOuterParens(raw);
    const orParts = splitTopLevel(clean, ' OR ');
    if (orParts.length > 1) return orParts.some(evalExpr);
    const andParts = splitTopLevel(clean, ' AND ');
    if (andParts.length > 1) return andParts.every(evalExpr);
    return allowed.has(clean);
  };
  return evalExpr(norm);
}

function cargoMetadata(extraArgs = []) {
  const stdout = execFileSync('cargo', ['metadata', '--format-version', '1', ...extraArgs], {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  return JSON.parse(stdout);
}

function prodClosure(meta, rootId) {
  const nodeMap = new Map((meta.resolve?.nodes || []).map((n) => [n.id, n]));
  const visited = new Set([rootId]);
  const queue = [rootId];
  while (queue.length > 0) {
    const cur = queue.shift();
    const node = nodeMap.get(cur);
    if (!node) continue;
    for (const dep of node.deps || []) {
      const kinds = dep.dep_kinds || [];
      const nonDev = kinds.length === 0 || kinds.some((k) => k.kind !== 'dev');
      if (nonDev && !visited.has(dep.pkg)) {
        visited.add(dep.pkg);
        queue.push(dep.pkg);
      }
    }
  }
  return visited;
}

function walkFiles(dir, out = [], symlinkEntries = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (['.git', '.herdr', 'target', 'node_modules', 'dist', 'build'].includes(entry.name)) continue;
    const full = join(dir, entry.name);
    const rel = relative(ROOT, full).replaceAll('\\', '/');
    if (entry.isSymbolicLink()) {
      // Record symlink paths before skipping traversal so forbidden entrypoint
      // symlinks (CLAUDE.md, nested AGENTS.md, apps/server/.agents) cannot hide.
      symlinkEntries.push(rel);
      continue;
    }
    if (entry.isDirectory()) {
      if (rel === 'apps/server/.agents') symlinkEntries.push(rel);
      walkFiles(full, out, symlinkEntries);
    } else {
      out.push(rel);
    }
  }
  return { files: out, symlinkEntries };
}

const failures = [];
const { files: allFiles, symlinkEntries } = walkFiles(ROOT);

// 1. Entrypoint hygiene (zero CLAUDE.md, nested AGENTS.md, apps/server/.agents, or .gitmodules)
for (const rel of [...allFiles, ...symlinkEntries]) {
  if (rel === 'CLAUDE.md' || rel.endsWith('/CLAUDE.md')) {
    failures.push(`CLAUDE.md is forbidden: ${rel}`);
  }
  if (rel.endsWith('/AGENTS.md')) {
    failures.push(`nested AGENTS.md is forbidden: ${rel}`);
  }
  if (rel === 'apps/server/.agents' || rel.startsWith('apps/server/.agents/')) {
    failures.push(`apps/server/.agents starter-kit directory is forbidden: ${rel}`);
  }
}
if (existsSync(join(ROOT, '.gitmodules'))) {
  failures.push('.gitmodules is forbidden: git submodules are disallowed');
}

// 2. Scan Cargo.toml and Cargo.lock directly for banned crates
for (const rel of allFiles.filter((f) => f === 'Cargo.toml' || f.endsWith('/Cargo.toml'))) {
  const text = readFileSync(join(ROOT, rel), 'utf8');
  for (const banned of BANNED_PREFIXES) {
    const re = new RegExp(`^\\s*${banned}[a-zA-Z0-9_-]*\\s*=`, 'm');
    if (re.test(text)) {
      failures.push(`banned dependency pattern \`${banned}\` declared in ${rel}`);
    }
  }
  for (const exact of BANNED_EXACT) {
    const re = new RegExp(`^\\s*${exact}\\s*=`, 'm');
    if (re.test(text)) {
      failures.push(`banned dependency \`${exact}\` declared in ${rel}`);
    }
  }
}

if (existsSync(join(ROOT, 'Cargo.lock'))) {
  const lockText = readFileSync(join(ROOT, 'Cargo.lock'), 'utf8');
  const lockPkgNames = [...lockText.matchAll(/^name = "([^"]+)"/gm)].map((m) => m[1]);
  let sqliteCount = 0;
  for (const name of lockPkgNames) {
    if (name === 'libsqlite3-sys') sqliteCount += 1;
    if (BANNED_EXACT.has(name) || matchesPattern(name, BANNED_PREFIXES)) {
      failures.push(`banned crate \`${name}\` found in Cargo.lock`);
    }
  }
  if (sqliteCount > 1) {
    failures.push(`Cargo.lock contains ${sqliteCount} libsqlite3-sys entries (must be <= 1)`);
  }
}

// 3. Cargo metadata graph & license audit across all 3 target triples (and standalone daemon)
const lockArgs = existsSync(join(ROOT, 'Cargo.lock')) ? ['--locked'] : [];
const unfiltered = cargoMetadata(lockArgs);
const wsIds = new Set(unfiltered.workspace_members);
const targetPackages = new Map();

for (const triple of ['x86_64-unknown-linux-gnu', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc']) {
  const meta = cargoMetadata([...lockArgs, '--filter-platform', triple]);
  const pkgById = new Map(meta.packages.map((p) => [p.id, p]));
  const members = new Set(meta.workspace_members);
  for (const pkg of meta.packages) {
    targetPackages.set(pkg.id, pkg);
  }
  for (const pkg of meta.packages) {
    if (!members.has(pkg.id)) continue;
    const ring = pkg.metadata?.agentchat?.ring ?? 4;
    const isShared =
      ring <= 2 ||
      ['agentchat-server', 'agentchat-cli', 'agentchat-mcp', 'agentchat-platform-portable'].includes(
        pkg.name
      );
    const closure = prodClosure(meta, pkg.id);
    if (isShared) {
      for (const depId of closure) {
        const depPkg = pkgById.get(depId);
        if (depPkg && matchesPattern(depPkg.name, LINUX_AND_DESKTOP_BANS)) {
          failures.push(
            `OS-agnostic crate \`${pkg.name}\` transitively depends on \`${depPkg.name}\` on ${triple}`
          );
        }
      }
    }
  }

  // Standalone daemon closure via `cargo tree` (exact per-package feature resolution without apps/tray)
  const daemonTree = execFileSync(
    'cargo',
    [
      'tree',
      ...lockArgs,
      '--edges',
      'normal',
      '-p',
      'agentchat-daemon',
      '--target',
      triple,
      '--prefix',
      'none',
      '--format',
      '{p}',
    ],
    { cwd: ROOT, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
  );
  for (const line of daemonTree.split(/\r?\n/)) {
    const depName = line.trim().split(/\s+/)[0];
    if (!depName) continue;
    if (matchesPattern(depName, DAEMON_DESKTOP_BANS)) {
      failures.push(
        `daemon \`agentchat-daemon\` transitively depends on desktop crate \`${depName}\` on ${triple}`
      );
    }
  }
}

for (const pkg of targetPackages.values()) {
  if (BANNED_EXACT.has(pkg.name) || matchesPattern(pkg.name, BANNED_PREFIXES)) {
    failures.push(`banned dependency \`${pkg.name}\` (${pkg.version}) in workspace graph`);
  }
  if (wsIds.has(pkg.id)) continue;
  if (pkg.source && !ALLOWED_REGISTRY_SOURCES.has(pkg.source)) {
    failures.push(`disallowed dependency source \`${pkg.source}\` on \`${pkg.name}\` (${pkg.version})`);
  }
  const allowed = new Set(ALLOWED_LICENSES);
  for (const exc of SCOPED_LICENSE_EXCEPTIONS.get(pkg.name) || []) allowed.add(exc);
  if (pkg.license) {
    if (!spdxAllowed(pkg.license, allowed)) {
      failures.push(`non-allowlisted license \`${pkg.license}\` on \`${pkg.name}\` (${pkg.version})`);
    }
  } else {
    failures.push(`missing reviewed SPDX license metadata on \`${pkg.name}\` (${pkg.version})${pkg.license_file ? ` (unreviewed license_file: ${pkg.license_file})` : ''}`);
  }
}

if (failures.length > 0) {
  for (const f of failures) console.error(`FAIL [check-boundaries]: ${f}`);
  process.exit(1);
}

console.log(
  `check-boundaries OK (${wsIds.size} workspace members, ${unfiltered.packages.length} resolved packages, 3 target triples, zero Linux leaks, zero banned deps).`
);
