#!/usr/bin/env node
// Stdlib Node audit for apps/server web build & npm OSI-permissive licenses.
// Invoked by `mise run web:check` and WP-6 (`AGENTCHAT_REQUIRE_WEB=1 mise run web:check`).
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = process.cwd();
const SERVER_DIR = join(ROOT, 'apps/server');
const NODE_MODULES = join(SERVER_DIR, 'node_modules');
const LOCK_PATH = join(SERVER_DIR, 'package-lock.json');
const SERVER_PKG_PATH = join(SERVER_DIR, 'package.json');
const REQUIRE_WEB = process.env.AGENTCHAT_REQUIRE_WEB === '1';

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
  'CC-BY-4.0',
  'Unlicense',
  'BlueOak-1.0.0',
  'Python-2.0',
]);

function hasBalancedParens(s) {
  let depth = 0;
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '(') depth += 1;
    else if (s[i] === ')') {
      depth -= 1;
      if (depth < 0) return false;
    }
  }
  return depth === 0;
}

function stripOuterParens(s) {
  let cur = s.trim();
  while (cur.startsWith('(') && cur.endsWith(')')) {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < cur.length; i += 1) {
      if (cur[i] === '(') depth += 1;
      else if (cur[i] === ')') {
        depth -= 1;
        if (depth === 0 && i + 1 < cur.length) {
          wrapsAll = false;
          break;
        }
      }
    }
    if (wrapsAll && depth === 0) cur = cur.slice(1, -1).trim();
    else break;
  }
  return cur;
}

function splitTopLevelWord(s, keyword) {
  const parts = [];
  let depth = 0;
  let start = 0;
  const upper = s.toUpperCase();
  const kUpper = keyword.toUpperCase();
  const isWordChar = (ch) => /[A-Z0-9._+-]/i.test(ch || '');
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '(') depth += 1;
    else if (s[i] === ')') depth -= 1;
    else if (
      depth === 0 &&
      upper.startsWith(kUpper, i) &&
      (i === 0 || !isWordChar(s[i - 1])) &&
      (i + keyword.length === s.length || !isWordChar(s[i + keyword.length]))
    ) {
      parts.push(s.slice(start, i).trim());
      i += keyword.length - 1;
      start = i + 1;
    }
  }
  parts.push(s.slice(start).trim());
  return parts;
}

// Balanced recursive SPDX expression evaluator: preserves grouping, AND > OR
// precedence, WITH exceptions, and rejects malformed expressions.
function checkSpdx(expr) {
  if (typeof expr !== 'string') return false;
  const trimmed = expr.trim();
  if (!trimmed || !hasBalancedParens(trimmed)) return false;

  // Legacy npm slash syntax (e.g. "MIT/Apache-2.0") is valid only as a simple OR list.
  const norm = trimmed.replace(/\s*\/\s*/g, ' OR ');

  const evalNode = (raw) => {
    const clean = stripOuterParens(raw);
    if (!clean || !hasBalancedParens(clean)) return false;

    const orParts = splitTopLevelWord(clean, 'OR');
    if (orParts.length > 1) {
      if (orParts.some((p) => !p)) return false;
      return orParts.some(evalNode);
    }

    const andParts = splitTopLevelWord(clean, 'AND');
    if (andParts.length > 1) {
      if (andParts.some((p) => !p)) return false;
      return andParts.every(evalNode);
    }

    if (clean.includes('(') || clean.includes(')')) return false;
    return ALLOWED_LICENSES.has(clean);
  };

  return evalNode(norm);
}

function runSelfTests() {
  const cases = [
    ['MIT', true],
    ['(MIT OR Apache-2.0)', true],
    ['(MIT OR GPL-3.0-only) AND GPL-3.0-only', false],
    ['GPL-3.0-only AND (MIT OR GPL-3.0-only)', false],
    ['(MIT OR GPL-3.0-only) AND (Apache-2.0 OR ISC)', true],
    ['MIT AND (ISC OR GPL-3.0-only)', true],
    ['MIT OR (GPL-3.0-only AND BSD-3-Clause)', true],
    ['(GPL-3.0-only AND MIT) OR (Apache-2.0 AND ISC)', true],
    ['Apache-2.0 WITH LLVM-exception', true],
    ['MIT WITH Custom-Disallowed-Exception', false],
    ['MIT/Apache-2.0', true],
    ['(MIT', false],
    ['MIT)', false],
    ['MIT OR ', false],
    ['', false],
  ];
  for (const [expr, expected] of cases) {
    const actual = checkSpdx(expr);
    if (actual !== expected) {
      console.error(`FAIL [npm-licenses --self-test]: checkSpdx(${JSON.stringify(expr)}) = ${actual}, expected ${expected}`);
      process.exit(1);
    }
  }
}

runSelfTests();
if (process.argv.includes('--self-test')) {
  console.log('npm-licenses --self-test OK.');
  process.exit(0);
}

const failures = [];
let lockAudited = 0;

// Always audit the full package-lock.json set (including optional platform variants)
// whenever package-lock.json exists or web verification is required.
if (existsSync(LOCK_PATH)) {
  try {
    const lock = JSON.parse(readFileSync(LOCK_PATH, 'utf8'));
    const packages = lock.packages || {};
    for (const [pkgPath, meta] of Object.entries(packages)) {
      if (pkgPath === '') continue;
      lockAudited += 1;
      const lic = typeof meta.license === 'string' ? meta.license : meta.license?.type;
      if (!checkSpdx(lic)) {
        failures.push(`package-lock ${pkgPath}@${meta.version || '?'}: non-allowlisted license "${lic || 'MISSING'}"`);
      }
    }
  } catch (err) {
    failures.push(`invalid package-lock.json at ${LOCK_PATH}: ${err.message}`);
  }
} else if (REQUIRE_WEB) {
  failures.push('AGENTCHAT_REQUIRE_WEB=1 but apps/server/package-lock.json does not exist.');
}

if (!existsSync(NODE_MODULES)) {
  if (REQUIRE_WEB) {
    failures.push('AGENTCHAT_REQUIRE_WEB=1 but apps/server/node_modules does not exist.');
  } else {
    if (failures.length > 0) {
      for (const f of failures) console.error(`FAIL [npm-licenses]: ${f}`);
      process.exit(1);
    }
    console.log(`SKIP web:check build (apps/server/node_modules not present and AGENTCHAT_REQUIRE_WEB!=1; ${lockAudited} locked npm packages audited).`);
    process.exit(0);
  }
}

let audited = 0;

function scanNodeModules(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = join(dir, entry.name);
    if (entry.name.startsWith('@') && entry.isDirectory()) {
      scanNodeModules(full);
      continue;
    }
    const pkgJson = join(full, 'package.json');
    if (existsSync(pkgJson)) {
      audited += 1;
      try {
        const pkg = JSON.parse(readFileSync(pkgJson, 'utf8'));
        const lic = typeof pkg.license === 'string' ? pkg.license : pkg.license?.type;
        if (!checkSpdx(lic)) {
          failures.push(`${pkg.name || entry.name}@${pkg.version || '?'}: non-allowlisted license "${lic || 'MISSING'}"`);
        }
      } catch (err) {
        failures.push(`invalid package.json at ${pkgJson}: ${err.message}`);
      }
      const nested = join(full, 'node_modules');
      if (existsSync(nested)) scanNodeModules(nested);
    }
  }
}

if (existsSync(NODE_MODULES)) {
  scanNodeModules(NODE_MODULES);
}

if (existsSync(SERVER_PKG_PATH)) {
  const pkg = JSON.parse(readFileSync(SERVER_PKG_PATH, 'utf8'));
  const scripts = pkg.scripts || {};
  if (REQUIRE_WEB) {
    if (!scripts.typecheck) failures.push('AGENTCHAT_REQUIRE_WEB=1 but apps/server/package.json has no typecheck script.');
    if (!scripts.build) failures.push('AGENTCHAT_REQUIRE_WEB=1 but apps/server/package.json has no build script.');
    if (audited === 0) failures.push('AGENTCHAT_REQUIRE_WEB=1 but apps/server/node_modules contains 0 audited packages.');
  }
  if (failures.length === 0) {
    if (scripts.typecheck) {
      execFileSync('npm', ['run', 'typecheck'], { cwd: SERVER_DIR, stdio: 'inherit' });
    }
    if (scripts.build) {
      execFileSync('npm', ['run', 'build'], { cwd: SERVER_DIR, stdio: 'inherit' });
    }
  }
} else if (REQUIRE_WEB) {
  failures.push('AGENTCHAT_REQUIRE_WEB=1 but apps/server/package.json does not exist.');
}

if (failures.length > 0) {
  for (const f of failures) console.error(`FAIL [npm-licenses]: ${f}`);
  process.exit(1);
}

console.log(`web:check OK (${audited} installed / ${lockAudited} locked npm packages audited, OSI-permissive licenses verified).`);
