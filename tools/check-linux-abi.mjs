#!/usr/bin/env node
// Checks that release binaries run on the oldest Linux we support (Debian 12, glibc 2.36).
//
//   node tools/check-linux-abi.mjs <bin-dir>     check the binaries a release will ship
//   node tools/check-linux-abi.mjs --self-test   check the checker against known readelf output
//
// Core binaries may link only a few base libraries and may not need a glibc newer than
// packaging/linux/glibc-floor.txt. A newer version is tolerated only when the linker marked it
// WEAK and every symbol using it is a weak reference we know the program checks before calling.
// agentchat-install must be static. agentchat-tray needs GTK and is optional, so it is not
// checked. Anything that cannot be read or understood fails.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FLOOR_FILE = join(ROOT, 'packaging', 'linux', 'glibc-floor.txt');

const CORE_BINS = ['agentchat', 'agentchatd', 'agentchat-mcp'];
const STATIC_BINS = ['agentchat-install'];

const ALLOWED_NEEDED = new Set([
  'libc.so.6',
  'libm.so.6',
  'libgcc_s.so.1',
  'libpthread.so.0',
  'librt.so.1',
  'libdl.so.2',
  'ld-linux-x86-64.so.2',
]);

// Rust's standard library looks these up at run time and falls back when they are missing.
const ALLOWED_NEWER_WEAK_SYMBOLS = new Set(['pidfd_spawnp', 'pidfd_getpid']);

// Marker versions without a number, and the first glibc that provides them.
const ABI_MARKERS = new Map([['GLIBC_ABI_DT_RELR', '2.36']]);

function parseFloor(text) {
  const floor = text.trim();
  if (!/^\d+\.\d+$/.test(floor)) throw new Error(`invalid glibc floor ${JSON.stringify(floor)}`);
  return floor;
}

function isNewer(version, floor) {
  const a = version.split('.').map(Number);
  const b = floor.split('.').map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff > 0;
  }
  return false;
}

/** Libraries listed as NEEDED in `readelf -d` output. */
function parseNeeded(dynamic) {
  return [...dynamic.matchAll(/\(NEEDED\)[^[\n]*\[([^\]\n]+)\]/g)].map((m) => m[1]);
}

/** glibc versions required according to `readelf -W -V` output, with their WEAK flag. */
function parseVersionNeeds(versions) {
  return [...versions.matchAll(/Name: (GLIBC_\S+)\s+Flags: (.*?)\s+Version: \d+/g)].map((m) => ({
    name: m[1],
    weak: /\bWEAK\b/.test(m[2]),
  }));
}

/** Undefined symbols bound to a glibc version in `readelf --dyn-syms -W` output. */
function parseGlibcImports(symbols) {
  const row = /^\s*\d+:\s+[0-9a-f]+\s+\S+\s+\S+\s+(\S+)\s+\S+\s+UND\s+([^\s@]+)@+(GLIBC_[^\s@]+)/gm;
  return [...symbols.matchAll(row)].map((m) => ({ bind: m[1], symbol: m[2], version: m[3] }));
}

/** First glibc providing `name`, or null when the name tells us nothing (GLIBC_PRIVATE). */
function glibcRelease(name) {
  return ABI_MARKERS.get(name) ?? name.match(/^GLIBC_(\d+(?:\.\d+)+)$/)?.[1] ?? null;
}

function checkCore({ dynamic, versions, symbols }, floor) {
  const problems = [];
  const needed = parseNeeded(dynamic);
  const needs = parseVersionNeeds(versions);
  const imports = parseGlibcImports(symbols);
  if (!needed.length || !needs.length || !imports.length) {
    return ['could not read its libraries, glibc versions and symbols from readelf'];
  }
  for (const lib of needed) {
    if (!ALLOWED_NEEDED.has(lib)) problems.push(`links ${lib}, which a minimal system may not have`);
  }
  for (const { name, weak } of needs) {
    const release = glibcRelease(name);
    if (release === null) {
      problems.push(`needs ${name}, which is tied to one particular glibc build`);
    } else if (isNewer(release, floor)) {
      const users = imports.filter((i) => i.version === name);
      if (!weak) {
        const list = users.map((i) => i.symbol).join(', ') || 'no listed symbol';
        problems.push(`needs ${name} (${list}), newer than glibc ${floor}`);
      } else if (!users.length) {
        problems.push(`has a weak need for ${name} that no listed symbol explains`);
      }
    }
  }
  for (const { bind, symbol, version } of imports) {
    const release = glibcRelease(version);
    if (release === null || !isNewer(release, floor)) continue;
    if (bind !== 'WEAK') {
      problems.push(`imports ${symbol}@${version} without a weak reference`);
    } else if (!ALLOWED_NEWER_WEAK_SYMBOLS.has(symbol)) {
      problems.push(`imports ${symbol}@${version}, which is not a known optional symbol`);
    }
  }
  return problems;
}

function checkStatic({ dynamic }) {
  if (!/There is no dynamic section|Dynamic section at offset/i.test(dynamic)) {
    return ['could not read its dynamic section from readelf'];
  }
  return parseNeeded(dynamic).map((lib) => `links ${lib} but must be static (build it with CGO_ENABLED=0)`);
}

function readelf(args, file) {
  return execFileSync('readelf', [...args, file], {
    encoding: 'utf8',
    env: { ...process.env, LC_ALL: 'C' },
    maxBuffer: 256 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function checkFile(name, file, floor) {
  if (!existsSync(file)) return ['is missing'];
  try {
    const dynamic = readelf(['-d'], file);
    if (STATIC_BINS.includes(name)) return checkStatic({ dynamic });
    const versions = readelf(['-W', '-V'], file);
    const symbols = readelf(['--dyn-syms', '-W'], file);
    return checkCore({ dynamic, versions, symbols }, floor);
  } catch (err) {
    return [`could not be read: ${String(err.stderr || err.message).trim()}`];
  }
}

function checkDir(dir) {
  const floor = parseFloor(readFileSync(FLOOR_FILE, 'utf8'));
  let failed = false;
  for (const name of [...CORE_BINS, ...STATIC_BINS]) {
    const problems = checkFile(name, join(dir, name), floor);
    for (const problem of problems) console.error(`FAIL [linux-abi]: ${name} ${problem}`);
    failed ||= problems.length > 0;
  }
  if (!failed) console.log(`OK [linux-abi]: core binaries run on glibc ${floor}; agentchat-install is static`);
  return !failed;
}

function selfTest() {
  const floor = '2.36';
  const dynamic = (...libs) =>
    libs.map((l) => ` 0x0000000000000001 (NEEDED)             Shared library: [${l}]`).join('\n');
  const versions = (...entries) =>
    ["Version needs section '.gnu.version_r' contains 1 entry:', '  000000: Version: 1  File: libc.so.6  Cnt: 9"]
      .concat(entries.map(([v, flags]) => `  0x0010:   Name: ${v}  Flags: ${flags}  Version: 7`))
      .join('\n');
  const symbols = (...entries) =>
    entries
      .map(([bind, s], i) => `     ${i + 1}: 0000000000000000     0 FUNC    ${bind.padEnd(6)} DEFAULT  UND ${s} (7)`)
      .join('\n');
  const base = {
    dynamic: dynamic('libgcc_s.so.1', 'libm.so.6', 'libc.so.6', 'ld-linux-x86-64.so.2'),
    versions: versions(['GLIBC_2.39', 'WEAK'], ['GLIBC_2.34', 'none'], ['GLIBC_2.2.5', 'none']),
    symbols: symbols(
      ['GLOBAL', '__libc_start_main@GLIBC_2.34'],
      ['WEAK', 'pidfd_spawnp@GLIBC_2.39'],
      ['WEAK', 'pidfd_getpid@GLIBC_2.39'],
      ['WEAK', '__gmon_start__'],
    ),
  };
  const core = (change = {}) => checkCore({ ...base, ...change }, floor);
  const cases = [
    ['a current build', core(), null],
    ['the floor itself', core({ versions: versions(['GLIBC_2.36', 'none']) }), null],
    ['the relative-relocation marker', core({ versions: versions(['GLIBC_ABI_DT_RELR', 'none']) }), null],
    ['an unlisted library', core({ dynamic: dynamic('libc.so.6', 'libgtk-4.so.1') }), /links libgtk-4/],
    [
      'a hard need for a newer glibc',
      core({ versions: versions(['GLIBC_2.38', 'none']), symbols: symbols(['GLOBAL', 'strlcpy@GLIBC_2.38']) }),
      /needs GLIBC_2\.38 \(strlcpy\)/,
    ],
    [
      'a hard symbol behind a weak version',
      core({ symbols: symbols(['GLOBAL', 'pidfd_spawnp@GLIBC_2.39']) }),
      /pidfd_spawnp@GLIBC_2\.39 without a weak/,
    ],
    ['an unknown weak symbol', core({ symbols: symbols(['WEAK', 'newcall@GLIBC_2.39']) }), /newcall.*not a known/],
    ['an unexplained weak version', core({ symbols: symbols(['GLOBAL', 'read@GLIBC_2.2.5']) }), /no listed symbol/],
    ['GLIBC_PRIVATE', core({ versions: versions(['GLIBC_PRIVATE', 'none']) }), /GLIBC_PRIVATE/],
    ['an unknown marker', core({ versions: versions(['GLIBC_ABI_GNU2_TLS', 'none']) }), /GNU2_TLS/],
    ['unreadable output', core({ versions: '' }), /could not read/],
    ['unreadable symbols', core({ symbols: '' }), /could not read/],
    ['a static installer', checkStatic({ dynamic: 'There is no dynamic section in this file.' }), null],
    [
      'a dynamic installer',
      checkStatic({ dynamic: `Dynamic section at offset 0x2df0 contains 1 entry:\n${dynamic('libc.so.6')}` }),
      /must be static/,
    ],
    ['unreadable static output', checkStatic({ dynamic: '' }), /could not read/],
    ['a missing file', checkFile('agentchat', join(ROOT, 'no-such-binary'), floor), /is missing/],
    ['a file that is not a program', checkFile('agentchat', FLOOR_FILE, floor), /could not be read/],
    ['2.4 against 2.36', isNewer('2.4', '2.36') ? ['newer'] : [], null],
    ['2.2.5 against 2.36', isNewer('2.2.5', '2.36') ? ['newer'] : [], null],
    ['the committed floor', parseFloor(readFileSync(FLOOR_FILE, 'utf8')) === floor ? [] : ['changed'], null],
  ];
  let failed = 0;
  for (const [name, problems, want] of cases) {
    const ok = want === null ? problems.length === 0 : problems.some((p) => want.test(p));
    if (ok) continue;
    failed++;
    console.error(`FAIL [linux-abi self-test]: ${name}: ${JSON.stringify(problems)}`);
  }
  if (!failed) console.log(`OK [linux-abi self-test]: ${cases.length} cases`);
  return failed === 0;
}

const args = process.argv.slice(2);
if (args.length !== 1 || (args[0].startsWith('-') && args[0] !== '--self-test')) {
  console.error('usage: node tools/check-linux-abi.mjs <bin-dir> | --self-test');
  process.exitCode = 2;
} else {
  process.exitCode = (args[0] === '--self-test' ? selfTest() : checkDir(args[0])) ? 0 : 1;
}
