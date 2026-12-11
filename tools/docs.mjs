#!/usr/bin/env node
// `node tools/docs.mjs build` regenerates AGENTS.md and .ai/rules/index.md.
// `node tools/docs.mjs check` verifies front matter, links, symlinks, AGENTS.md cap,
// absence of CLAUDE.md, and generated file freshness.
// Standard-library only (zero external dependencies).
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

const ROOT = process.cwd();
const MAIN = '.ai/guidelines/main.md';
const RESOLVER = '.ai/guidelines/resolver.md';
const AGENTS = 'AGENTS.md';
const RULES_INDEX = '.ai/rules/index.md';
const MANIFEST = 'docs/manifest.json';
const MAX_AGENTS_BYTES = 8000;
const MAX_AGENTS_LINES = 200;
const VALID_DOC_CLASSES = new Set(['guide', 'generated', 'record', 'frozen']);
const IGNORE_DIRS = new Set(['.git', '.herdr', 'node_modules', 'target', 'build', 'dist', 'spikes', '.venv']);

function walk(dir, out = [], specialEntries = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    const rel = relative(ROOT, full).replaceAll('\\', '/');
    if (entry.isSymbolicLink()) {
      specialEntries.push(rel);
      continue;
    }
    if (entry.isDirectory()) {
      if (rel === 'apps/server/.agents') specialEntries.push(rel);
      walk(full, out, specialEntries);
    } else {
      out.push(rel);
    }
  }
  out.sort();
  specialEntries.sort();
  return { files: out, specialEntries };
}

function parseFrontMatter(raw) {
  const m = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!m) return null;
  const data = {};
  let currentKey = null;
  for (const line of m[1].split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const listItem = line.match(/^\s+-\s+(.*)$/);
    if (listItem && currentKey) {
      data[currentKey].push(listItem[1].trim().replace(/^['"]|['"]$/g, ''));
      continue;
    }
    const kv = line.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
    if (!kv) continue;
    const [, key, valRaw] = kv;
    const val = valRaw.trim();
    if (val === '[]') {
      data[key] = [];
      currentKey = null;
    } else if (val === '') {
      data[key] = [];
      currentKey = key;
    } else if (val.startsWith('[') && val.endsWith(']')) {
      data[key] = val
        .slice(1, -1)
        .split(',')
        .map((s) => s.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean);
      currentKey = null;
    } else {
      data[key] = val.replace(/^['"]|['"]$/g, '');
      currentKey = null;
    }
  }
  return { data, body: m[2].trim() };
}

const { files, specialEntries } = walk(ROOT);
const failures = [];
const fail = (owner, msg) => failures.push({ owner, msg });

function loadDocClasses() {
  const full = join(ROOT, MANIFEST);
  if (!existsSync(full)) return {};
  try {
    const parsed = JSON.parse(readFileSync(full, 'utf8'));
    const classes = parsed.classes || parsed;
    for (const [docPath, docClass] of Object.entries(classes)) {
      if (!VALID_DOC_CLASSES.has(docClass)) {
        fail(MANIFEST, `${docPath}: invalid doc class "${docClass}" (expected guide|generated|record|frozen)`);
      }
    }
    return classes;
  } catch (err) {
    fail(MANIFEST, `invalid JSON: ${err.message}`);
    return {};
  }
}

const docClasses = loadDocClasses();
const docClassOf = (rel) => docClasses[rel] || 'guide';

const readDoc = (rel, owner) => {
  const parsed = parseFrontMatter(readFileSync(join(ROOT, rel), 'utf8'));
  if (!parsed) {
    fail(owner, `${rel} is missing YAML front matter`);
    return null;
  }
  return { path: rel, ...parsed };
};

const main = readDoc(MAIN, MAIN);
const resolver = readFileSync(join(ROOT, RESOLVER), 'utf8').trim();
const docs = files
  .filter((f) => f.startsWith('docs/') && f.endsWith('.md') && docClassOf(f) === 'guide')
  .map((f) => readDoc(f, RESOLVER))
  .filter(Boolean);
const traps = files
  .filter((f) => /^\.ai\/rules\/[^/]+\.md$/.test(f) && f !== RULES_INDEX)
  .map((f) => readDoc(f, RESOLVER))
  .filter(Boolean);
const skills = files
  .filter((f) => /^\.ai\/skills\/[^/]+\/SKILL\.md$/.test(f))
  .map((f) => readDoc(f, MAIN))
  .filter(Boolean);

const isNonEmptyStr = (v) => typeof v === 'string' && v.trim().length > 0;
const isNonEmptyStringList = (v) => Array.isArray(v) && v.every(isNonEmptyStr);

for (const d of docs) {
  if (!isNonEmptyStr(d.data.read_when)) fail(RESOLVER, `${d.path}: missing or blank read_when`);
  for (const k of ['paths', 'checks']) {
    if (!isNonEmptyStringList(d.data[k])) fail(RESOLVER, `${d.path}: invalid or blank item in ${k} list`);
  }
}
for (const t of traps) {
  if (!isNonEmptyStringList(t.data.paths) || t.data.paths.length === 0) {
    fail(RESOLVER, `${t.path}: trap rule needs non-empty paths`);
  }
}
for (const s of skills) {
  if (!isNonEmptyStr(s.data.name) || !isNonEmptyStr(s.data.description)) {
    fail(MAIN, `${s.path}: skill needs non-empty name and description`);
  }
}

function renderAgents() {
  const byTask = docs.map((d) => `| ${d.data.read_when} | [${d.path}](${d.path}) |`);
  const byPath = [...docs, ...traps]
    .flatMap((d) => (d.data.paths || []).map((p) => ({ p, doc: d.path })))
    .sort((a, b) => a.p.localeCompare(b.p) || a.doc.localeCompare(b.doc))
    .map(({ p, doc }) => `| \`${p}\` | [${doc}](${doc}) |`);
  const byCheck = docs
    .flatMap((d) => (d.data.checks || []).map((c) => ({ c, doc: d.path })))
    .sort((a, b) => a.c.localeCompare(b.c) || a.doc.localeCompare(b.doc))
    .map(({ c, doc }) => `| \`${c}\` | [${doc}](${doc}) |`);
  const skillRows = skills.map((s) => `| \`${s.data.name}\` | ${s.data.description} | [${s.path}](${s.path}) |`);

  return [
    main ? main.body : '',
    '',
    resolver,
    '',
    '### By what you are doing',
    '',
    '| You are | Read |',
    '| --- | --- |',
    ...byTask,
    '',
    '### By the path you are editing',
    '',
    '| Path | Read |',
    '| --- | --- |',
    ...(byPath.length ? byPath : ['| *(none yet)* | — |']),
    '',
    '### By the check that failed',
    '',
    '| Check | Read |',
    '| --- | --- |',
    ...(byCheck.length ? byCheck : ['| *(none yet)* | — |']),
    '',
    '### Repository Skills',
    '',
    '| Skill | Purpose | Path |',
    '| --- | --- | --- |',
    ...skillRows,
    '',
  ].join('\n');
}

function renderRulesIndex() {
  const rows = traps.map((t) => `- [${t.path}](${relative('.ai/rules', t.path)}) — paths: ${(t.data.paths || []).map((p) => `\`${p}\``).join(', ')}`);
  return [
    '<!-- Generated by `mise run docs:build`. Do not edit directly. -->',
    '# Path Rules Index',
    '',
    ...(rows.length ? rows : ['- *(no path trap rules yet)*']),
    '',
  ].join('\n');
}

const cmd = process.argv[2] || 'check';
const expectedAgents = renderAgents();
const expectedRulesIndex = renderRulesIndex();

const agentsBytes = Buffer.byteLength(expectedAgents, 'utf8');
const agentsLines = expectedAgents.split('\n').length;
if (agentsBytes > MAX_AGENTS_BYTES) {
  fail(AGENTS, `${AGENTS} exceeds ${MAX_AGENTS_BYTES} UTF-8 bytes (${agentsBytes} bytes); group entries into subindexes`);
}
if (agentsLines > MAX_AGENTS_LINES) {
  fail(AGENTS, `${AGENTS} exceeds ${MAX_AGENTS_LINES} lines (${agentsLines} lines); group entries into subindexes`);
}

if (cmd === 'build') {
  if (failures.length) {
    for (const f of failures) console.error(`[${f.owner}] ${f.msg}`);
    process.exit(1);
  }
  writeFileSync(join(ROOT, AGENTS), expectedAgents);
  writeFileSync(join(ROOT, RULES_INDEX), expectedRulesIndex);
  console.log(`Built ${AGENTS} (${agentsBytes} bytes, ${agentsLines} lines) and ${RULES_INDEX} (${docs.length} docs, ${traps.length} traps, ${skills.length} skills).`);
  process.exit(0);
}

// Check mode
for (const rel of [...files, ...specialEntries]) {
  if (rel === 'CLAUDE.md' || rel.endsWith('/CLAUDE.md')) {
    fail(MAIN, `CLAUDE.md found (${rel}): Claude Code auto-reads AGENTS.md; remove CLAUDE.md files/symlinks`);
  }
  if (rel.endsWith('/AGENTS.md')) {
    fail(MAIN, `nested AGENTS.md is forbidden (${rel})`);
  }
  if (rel === 'apps/server/.agents' || rel.startsWith('apps/server/.agents/')) {
    fail(MAIN, `apps/server/.agents starter-kit directory is forbidden (${rel})`);
  }
}
for (const [linkPath, target] of [
  ['.claude/skills', '../.ai/skills'],
  ['.claude/rules', '../.ai/rules'],
  ['.agents/skills', '../.ai/skills'],
]) {
  const full = join(ROOT, linkPath);
  if (!existsSync(full) || !lstatSync(full).isSymbolicLink() || readlinkSync(full) !== target) {
    fail(MAIN, `${linkPath} must be a symlink to ${target}`);
  }
}
for (const appComposer of files.filter((f) => /^apps\/[^/]+\/composer\.json$/.test(f))) {
  const parsed = JSON.parse(readFileSync(join(ROOT, appComposer), 'utf8'));
  const repos = Array.isArray(parsed.repositories) ? parsed.repositories : Object.values(parsed.repositories || {});
  for (const repo of repos) {
    if (repo?.type === 'path' && repo.options?.symlink !== false) {
      fail(appComposer, `path repository ${repo.url} must set "options": {"symlink": false} for monorepo root-directory deploys`);
    }
  }
}
if (!existsSync(join(ROOT, AGENTS)) || readFileSync(join(ROOT, AGENTS), 'utf8') !== expectedAgents) {
  fail(MAIN, `${AGENTS} is stale; run \`mise run docs:build\``);
}
if (!existsSync(join(ROOT, RULES_INDEX)) || readFileSync(join(ROOT, RULES_INDEX), 'utf8') !== expectedRulesIndex) {
  fail(RESOLVER, `${RULES_INDEX} is stale; run \`mise run docs:build\``);
}
const linkCheckedDocs = [
  AGENTS,
  ...docs.map((d) => d.path),
  ...traps.map((t) => t.path),
  ...skills.map((s) => s.path),
  ...files.filter((f) => f.startsWith('docs/') && f.endsWith('.md') && docClassOf(f) !== 'guide'),
];
for (const rel of [...new Set(linkCheckedDocs)]) {
  const text = readFileSync(join(ROOT, rel), 'utf8');
  for (const m of text.matchAll(/\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)/g)) {
    const href = m[1];
    if (/^(https?:|mailto:|file:)/.test(href)) continue;
    const target = resolve(dirname(join(ROOT, rel)), href);
    if (!existsSync(target)) fail(rel, `broken link: ${href}`);
  }
}

if (failures.length) {
  for (const f of failures) console.error(`FAIL [${f.owner}]: ${f.msg}`);
  process.exit(1);
}
console.log(`docs:check OK (${docs.length} docs, ${traps.length} traps, ${skills.length} skills, AGENTS.md ${agentsBytes} bytes / ${agentsLines} lines).`);
