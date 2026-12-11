#!/usr/bin/env node
// Verifies a parallel work-package branch touches ONLY its exclusive ownedPaths (+ docs/architecture/icr/WP<n>-*.md).
// Usage: node tools/check-ownership.mjs --wp WP-1 --base main
import { execFileSync } from 'node:child_process';

const OWNED_PATHS = {
  'WP-1': [
    'crates/crypto/**',
    'crates/scanner/**',
    'crates/policy/**',
    'docs/architecture/security.md',
    'docs/rules/limits.md',
  ],
  'WP-2': [
    'crates/store/**',
    'crates/transport/**',
    'crates/transport-iroh/**',
    'crates/server-client/**',
    'docs/architecture/transport.md',
  ],
  'WP-3': [
    'crates/engine/**',
    'crates/answering/**',
    'docs/architecture/engine.md',
  ],
  'WP-4': [
    'crates/connector-host/**',
    'crates/mock-model/**',
    'connectors/**',
    'docs/architecture/connectors.md',
  ],
  'WP-5': [
    'crates/presenter/**',
    'crates/shell/**',
    'crates/platform-portable/**',
    'crates/platform-linux/**',
    'crates/platform-macos/**',
    'crates/platform-windows/**',
    'apps/daemon/**',
    'apps/tray/**',
    'apps/cli/**',
    'apps/mcp/**',
    'apps/installer/**',
    'packaging/install.sh',
    'packaging/linux/**',
    'packaging/macos/**',
    'packaging/windows/**',
    'assets/icons/**',
    'contracts/fixtures/view/**',
    'docs/architecture/platform.md',
    'docs/architecture/views.md',
  ],
  'WP-6': [
    'apps/server/**',
    'packaging/server/**',
    'docs/architecture/server.md',
  ],
};

function parseArgs(argv) {
  let wp = null;
  let base = 'main';
  let selfTest = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--self-test') {
      selfTest = true;
    } else if (argv[i] === '--wp' && argv[i + 1]) {
      wp = argv[i + 1];
      i += 1;
    } else if (argv[i] === '--base' && argv[i + 1]) {
      base = argv[i + 1];
      i += 1;
    }
  }
  return { wp, base, selfTest };
}

function matchesGlob(filePath, pattern) {
  if (pattern.endsWith('/**')) {
    const prefix = pattern.slice(0, -3);
    return filePath === prefix || filePath.startsWith(`${prefix}/`);
  }
  if (pattern.includes('*')) {
    const escaped = pattern
      .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      .replaceAll('\\*', '[^/]*');
    return new RegExp(`^${escaped}$`).test(filePath);
  }
  return filePath === pattern;
}

function runSelfTests() {
  const cases = [
    // Exact path matches
    ['docs/architecture/security.md', 'docs/architecture/security.md', true],
    ['docs/architecture/security.mdx', 'docs/architecture/security.md', false],
    // Recursive directory globs
    ['crates/crypto/src/lib.rs', 'crates/crypto/**', true],
    ['crates/crypto', 'crates/crypto/**', true],
    ['crates/crypto-extra/src/lib.rs', 'crates/crypto/**', false],
    // Single-segment wildcard ICR filenames (Sol-F25 regression)
    ['docs/architecture/icr/WP1-001-protocol.md', 'docs/architecture/icr/WP1-*.md', true],
    ['docs/architecture/icr/WP5-platform-api.md', 'docs/architecture/icr/WP5-*.md', true],
    ['docs/architecture/icr/WP1-.md', 'docs/architecture/icr/WP1-*.md', true],
    ['docs/architecture/icr/WP1.md', 'docs/architecture/icr/WP1-*.md', false],
    ['docs/architecture/icr/WP2-001-protocol.md', 'docs/architecture/icr/WP1-*.md', false],
    ['docs/architecture/icr/WP1-sub/nested.md', 'docs/architecture/icr/WP1-*.md', false],
    ['docs/architecture/icr/WP1-001Xmd', 'docs/architecture/icr/WP1-*.md', false],
    ['docs/architecture/icr/WP1-001.txt', 'docs/architecture/icr/WP1-*.md', false],
  ];
  for (const [filePath, pattern, expected] of cases) {
    const actual = matchesGlob(filePath, pattern);
    if (actual !== expected) {
      console.error(
        `FAIL [check-ownership --self-test]: matchesGlob(${JSON.stringify(filePath)}, ${JSON.stringify(pattern)}) = ${actual}, expected ${expected}`
      );
      process.exit(1);
    }
  }
  console.log(`check-ownership --self-test OK (${cases.length} glob cases verified).`);
}

const { wp, base, selfTest } = parseArgs(process.argv.slice(2));
if (selfTest) {
  runSelfTests();
  process.exit(0);
}
if (!wp || !OWNED_PATHS[wp]) {
  console.error(
    `Usage: node tools/check-ownership.mjs --wp <${Object.keys(OWNED_PATHS).join('|')}> [--base main] | --self-test`
  );
  process.exit(1);
}

const wpNum = wp.replace(/^WP-/, '');
const allowed = [...OWNED_PATHS[wp], `docs/architecture/icr/WP${wpNum}-*.md`];

const changed = new Set();
try {
  const committed = execFileSync('git', ['diff', '--name-only', `${base}...HEAD`], {
    encoding: 'utf8',
  });
  for (const line of committed.split(/\r?\n/)) {
    if (line.trim()) changed.add(line.trim());
  }
} catch (err) {
  console.error(`FAIL [check-ownership]: git diff against ${base} failed: ${err.message}`);
  process.exit(1);
}

const status = execFileSync('git', ['status', '--porcelain', '-uall'], { encoding: 'utf8' });
for (const line of status.split(/\r?\n/)) {
  if (!line.trim()) continue;
  const rawPath = line.slice(3).trim();
  const pathPart = rawPath.includes(' -> ') ? rawPath.split(' -> ').pop() : rawPath;
  if (pathPart) changed.add(pathPart);
}

const violations = [];
for (const file of [...changed].sort()) {
  if (!allowed.some((pat) => matchesGlob(file, pat))) {
    violations.push(file);
  }
}

if (violations.length > 0) {
  console.error(`FAIL [check-ownership] ${wp} touched files outside its ownedPaths:`);
  for (const v of violations) console.error(`  - ${v}`);
  process.exit(1);
}

console.log(`check-ownership OK (${wp}: ${changed.size} changed file(s), all within ownedPaths).`);
