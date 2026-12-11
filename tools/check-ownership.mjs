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
    'docs/rules/harness-configs.md',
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
    'connectors/upstream-schemas/harnesses/**',
    'packaging/install.sh',
    'packaging/linux/**',
    'packaging/macos/**',
    'packaging/windows/**',
    'assets/icons/**',
    'contracts/fixtures/view/**',
    'docs/architecture/platform.md',
    'docs/architecture/views.md',
    'docs/rules/harness-configs.md',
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

// Parse NUL-delimited path output (git diff --name-only -z --no-renames), preserving
// literal filenames including spaces, arrows, quotes, and non-ASCII characters.
function parseNullPaths(raw) {
  const out = [];
  for (const part of raw.split('\0')) {
    if (part.length > 0) out.push(part);
  }
  return out;
}

// Parse `git status --porcelain=v1 -z -uall`, recording BOTH destination and source
// paths for renames/copies so moving an out-of-scope file into an owned directory
// cannot hide the out-of-scope removal.
function parsePorcelainZ(raw) {
  const out = [];
  const entries = raw.split('\0');
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.length < 4) continue;
    const x = entry[0];
    const y = entry[1];
    const path = entry.slice(3);
    if (path.length > 0) out.push(path);
    if (x === 'R' || y === 'R' || x === 'C' || y === 'C') {
      const origPath = entries[i + 1];
      if (origPath && origPath.length > 0) out.push(origPath);
      i += 1;
    }
  }
  return out;
}

function allowedPatternsFor(wp) {
  const wpNum = wp.replace(/^WP-/, '');
  return [...OWNED_PATHS[wp], `docs/architecture/icr/WP${wpNum}-*.md`];
}

function checkOwnershipPaths(wp, paths) {
  const allowed = allowedPatternsFor(wp);
  return [...new Set(paths)]
    .sort()
    .filter((file) => !allowed.some((pat) => matchesGlob(file, pat)));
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

  // IP-33 regression: cross-package renames must catch BOTH source and destination,
  // and literal filenames with spaces, arrows, and non-ASCII must stay intact.
  const porcelainCrossRename = 'R  apps/cli/src/moved.rs\0crates/crypto/src/secret.rs\0';
  const crossPaths = parsePorcelainZ(porcelainCrossRename);
  const crossViolations = checkOwnershipPaths('WP-5', crossPaths);
  if (crossViolations.length !== 1 || crossViolations[0] !== 'crates/crypto/src/secret.rs') {
    console.error(`FAIL [check-ownership --self-test]: cross-package rename missed source: ${JSON.stringify(crossViolations)}`);
    process.exit(1);
  }

  const porcelainWeirdName = '?? apps/cli/src/a -> b café .rs\0';
  const weirdPaths = parsePorcelainZ(porcelainWeirdName);
  if (weirdPaths.length !== 1 || weirdPaths[0] !== 'apps/cli/src/a -> b café .rs') {
    console.error(`FAIL [check-ownership --self-test]: literal filename altered: ${JSON.stringify(weirdPaths)}`);
    process.exit(1);
  }

  const nullDiff = 'apps/cli/src/clients.rs\0connectors/upstream-schemas/harnesses/agy/profiles/1.5.27.toml\0docs/rules/harness-configs.md\0';
  const diffPaths = parseNullPaths(nullDiff);
  // IP-73 regression: WP-5 clients.rs + harness profile + harness-configs.md allowed;
  // unrelated connector code in WP-5 still rejected; WP-4 connector + harness-configs.md allowed.
  if (checkOwnershipPaths('WP-5', diffPaths).length !== 0) {
    console.error(`FAIL [check-ownership --self-test]: valid WP-5 harness change rejected: ${JSON.stringify(checkOwnershipPaths('WP-5', diffPaths))}`);
    process.exit(1);
  }
  if (checkOwnershipPaths('WP-4', ['connectors/herdr/src/lib.rs', 'docs/rules/harness-configs.md']).length !== 0) {
    console.error('FAIL [check-ownership --self-test]: valid WP-4 connector + guide change rejected');
    process.exit(1);
  }
  const wp5ConnectorLeak = checkOwnershipPaths('WP-5', ['connectors/herdr/src/lib.rs']);
  if (wp5ConnectorLeak.length !== 1) {
    console.error('FAIL [check-ownership --self-test]: WP-5 must not own connector crates');
    process.exit(1);
  }

  console.log(`check-ownership --self-test OK (${cases.length} glob cases + rename/literal/harness-doc cases verified).`);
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

const changed = new Set();
try {
  const committed = execFileSync('git', ['diff', '--name-only', '-z', '--no-renames', `${base}...HEAD`], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  for (const p of parseNullPaths(committed)) {
    changed.add(p);
  }
} catch (err) {
  console.error(`FAIL [check-ownership]: git diff against ${base} failed: ${err.message}`);
  process.exit(1);
}

const status = execFileSync('git', ['status', '--porcelain=v1', '-z', '-uall'], {
  encoding: 'utf8',
  maxBuffer: 32 * 1024 * 1024,
});
for (const p of parsePorcelainZ(status)) {
  changed.add(p);
}

const violations = checkOwnershipPaths(wp, [...changed]);
if (violations.length > 0) {
  console.error(`FAIL [check-ownership] ${wp} touched files outside its ownedPaths:`);
  for (const v of violations) console.error(`  - ${v}`);
  process.exit(1);
}

console.log(`check-ownership OK (${wp}: ${changed.size} changed file(s), all within ownedPaths).`);
