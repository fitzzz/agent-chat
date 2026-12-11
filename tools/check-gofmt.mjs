#!/usr/bin/env node
// Portable gofmt check: verifies gofmt succeeds AND reports zero unformatted Go files.
import { spawnSync } from 'node:child_process';

const res = spawnSync('gofmt', ['-l', '.'], { encoding: 'utf8' });
if (res.error) {
  console.error(`FAIL [gofmt]: could not execute gofmt: ${res.error.message}`);
  process.exit(1);
}
if (res.status !== 0) {
  if (res.stderr) process.stderr.write(res.stderr);
  console.error(`FAIL [gofmt]: gofmt exited with status ${res.status}`);
  process.exit(1);
}
const files = (res.stdout || '')
  .split(/\r?\n/)
  .map((s) => s.trim())
  .filter(Boolean);
if (files.length > 0) {
  console.error('FAIL [gofmt]: unformatted Go files (run `gofmt -w .` in apps/installer):');
  for (const f of files) console.error(`  - ${f}`);
  process.exit(1);
}
console.log('gofmt OK.');
