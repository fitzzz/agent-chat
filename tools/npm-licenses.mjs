#!/usr/bin/env node
// Stdlib Node audit for apps/server web build & npm OSI-permissive licenses.
// Invoked by `mise run web:check` and WP-6 (`AGENTCHAT_REQUIRE_WEB=1 mise run web:check`).
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = process.cwd();
const SERVER_DIR = join(ROOT, 'apps/server');
const NODE_MODULES = join(SERVER_DIR, 'node_modules');
const REQUIRE_WEB = process.env.AGENTCHAT_REQUIRE_WEB === '1';

const ALLOWED_LICENSES = new Set([
  'MIT',
  'MIT-0',
  'Apache-2.0',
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

function checkSpdx(expr) {
  if (!expr) return false;
  const cleaned = expr.replace(/[()]/g, '').replaceAll('/', ' OR ');
  const orParts = cleaned.split(/\s+OR\s+/i);
  return orParts.some((part) => {
    const andParts = part.split(/\s+AND\s+/i);
    return andParts.every((tok) => ALLOWED_LICENSES.has(tok.trim()));
  });
}

if (!existsSync(NODE_MODULES)) {
  if (REQUIRE_WEB) {
    console.error('FAIL [web:check]: AGENTCHAT_REQUIRE_WEB=1 but apps/server/node_modules does not exist.');
    process.exit(1);
  }
  console.log('SKIP web:check (apps/server/node_modules not present and AGENTCHAT_REQUIRE_WEB!=1).');
  process.exit(0);
}

const failures = [];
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

scanNodeModules(NODE_MODULES);

const serverPkgPath = join(SERVER_DIR, 'package.json');
if (existsSync(serverPkgPath)) {
  const pkg = JSON.parse(readFileSync(serverPkgPath, 'utf8'));
  const scripts = pkg.scripts || {};
  if (scripts.typecheck) {
    execFileSync('npm', ['run', 'typecheck'], { cwd: SERVER_DIR, stdio: 'inherit' });
  }
  if (scripts.build) {
    execFileSync('npm', ['run', 'build'], { cwd: SERVER_DIR, stdio: 'inherit' });
  }
}

if (failures.length > 0) {
  for (const f of failures) console.error(`FAIL [npm-licenses]: ${f}`);
  process.exit(1);
}

console.log(`web:check OK (${audited} npm packages audited, OSI-permissive licenses verified).`);
