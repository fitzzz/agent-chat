#!/usr/bin/env node
// `node tools/docs.mjs build` regenerates AGENTS.md, .ai/rules/index.md, and configured docs/index/*.md subindexes.
// `node tools/docs.mjs check` verifies front matter, links, symlinks, AGENTS.md cap,
// .ai/autonomously-agent-repo.json + mandatory deliverables, absence of CLAUDE.md and
// .github/workflows/, and generated file freshness.
// Standard-library only (zero external dependencies).
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const MAIN = '.ai/guidelines/main.md';
const RESOLVER = '.ai/guidelines/resolver.md';
const REPO_STAMP = '.ai/autonomously-agent-repo.json';
const AGENTS = 'AGENTS.md';
const RULES_INDEX = '.ai/rules/index.md';
const MANIFEST = 'docs/manifest.json';
const MAX_AGENTS_BYTES = 8000;
const MAX_AGENTS_LINES = 200;
const VALID_DOC_CLASSES = new Set(['guide', 'generated', 'record', 'frozen']);
const IGNORE_DIRS = new Set(['.git', '.herdr', 'node_modules', 'target', 'build', 'dist', 'spikes', '.venv']);

const MANDATORY_DELIVERABLES = [
  '.ai/guidelines/main.md',
  '.ai/rules/index.md',
  'docs/operations/human-in-the-loop.md',
  'docs/product/vision-and-preferences.md',
  'docs/rules/naming.md',
  'docs/rules/architecture.md',
  'AGENTS.md',
];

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

function loadManifest() {
  const full = join(ROOT, MANIFEST);
  if (!existsSync(full)) return { classes: {}, subindexes: {} };
  try {
    const parsed = JSON.parse(readFileSync(full, 'utf8'));
    const classes = parsed.classes || parsed;
    for (const [docPath, docClass] of Object.entries(classes)) {
      if (!VALID_DOC_CLASSES.has(docClass)) {
        fail(MANIFEST, `${docPath}: invalid doc class "${docClass}" (expected guide|generated|record|frozen)`);
      }
    }
    const subindexes = parsed.subindexes || {};
    return { classes, subindexes };
  } catch (err) {
    fail(MANIFEST, `invalid JSON: ${err.message}`);
    return { classes: {}, subindexes: {} };
  }
}

const { classes: docClasses, subindexes } = loadManifest();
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
  for (const checkItem of d.data.checks || []) {
    if (!checkItem.includes(' ') && !existsSync(join(ROOT, checkItem))) {
      fail(d.path, `checks target does not exist: ${checkItem}`);
    }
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

function validateRepoStamp() {
  const full = join(ROOT, REPO_STAMP);
  if (!existsSync(full)) {
    fail(REPO_STAMP, `${REPO_STAMP} is missing`);
    return;
  }
  try {
    const parsed = JSON.parse(readFileSync(full, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      fail(REPO_STAMP, 'must be a JSON object');
      return;
    }
    if (parsed.schema_version !== 1) {
      fail(REPO_STAMP, `schema_version must be 1 (got ${JSON.stringify(parsed.schema_version)})`);
    }
    if (parsed.skill !== 'autonomously-agent-repo') {
      fail(REPO_STAMP, `skill must be "autonomously-agent-repo" (got ${JSON.stringify(parsed.skill)})`);
    }
    if (typeof parsed.adopted_at !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(parsed.adopted_at)) {
      fail(REPO_STAMP, `adopted_at must be an ISO YYYY-MM-DD date (got ${JSON.stringify(parsed.adopted_at)})`);
    }
    if (typeof parsed.skill_version !== 'string' || !parsed.skill_version.trim()) {
      fail(REPO_STAMP, 'missing non-empty "skill_version" string');
    }
    if (traps.length === 0) {
      fail(REPO_STAMP, 'at least one path-scoped rule in .ai/rules/ is required');
    }
    for (const deliverable of MANDATORY_DELIVERABLES) {
      if (!existsSync(join(ROOT, deliverable))) {
        fail(REPO_STAMP, `mandatory deliverable missing while stamp exists: ${deliverable}`);
      }
    }
  } catch (err) {
    fail(REPO_STAMP, `invalid JSON: ${err.message}`);
  }
}

validateRepoStamp();

function stripCodeForLinkCheck(markdown) {
  let out = markdown.replace(/^[ \t]*(`{3,}|~{3,})[^\r\n]*\r?\n[\s\S]*?^[ \t]*\1[ \t]*$/gm, '');
  out = out.replace(/(`+)([\s\S]*?)\1/g, '');
  return out;
}

function buildLinkLabels(entries) {
  const counts = new Map();
  for (const e of entries) {
    const base = basename(e.path);
    counts.set(base, (counts.get(base) || 0) + 1);
  }
  return (docPath) => {
    const base = basename(docPath);
    if ((counts.get(base) || 0) > 1) {
      const parent = basename(dirname(docPath));
      return `${parent}/${base}`;
    }
    return base;
  };
}

function relHref(fromFile, toFile) {
  return relative(dirname(fromFile), toFile).replaceAll('\\', '/');
}

function computePathRows(fromFile, labelOf) {
  const pathsByDoc = new Map();
  for (const d of [...docs, ...traps]) {
    const list = (d.data.paths || []).filter(Boolean);
    if (list.length === 0) continue;
    const set = pathsByDoc.get(d.path) || new Set();
    for (const p of list) set.add(p);
    pathsByDoc.set(d.path, set);
  }
  return [...pathsByDoc.entries()]
    .map(([doc, set]) => {
      const sorted = [...set].sort((a, b) => a.localeCompare(b));
      return { first: sorted[0], doc, cell: sorted.map((p) => `\`${p}\``).join(', ') };
    })
    .sort((a, b) => a.first.localeCompare(b.first) || a.doc.localeCompare(b.doc))
    .map(({ cell, doc }) => `| ${cell} | [${labelOf(doc)}](${fromFile ? relHref(fromFile, doc) : doc}) |`);
}

function renderSubindexes() {
  const labelOf = buildLinkLabels([...docs, ...traps]);
  const generated = new Map();
  const groupedDocPaths = new Set();
  const taskSubindexRows = [];
  let pathsSubindexFile = null;

  for (const [outPath, spec] of Object.entries(subindexes)) {
    if (spec.kind === 'paths') {
      pathsSubindexFile = outPath;
      const rows = computePathRows(outPath, labelOf);
      const body = [
        '<!-- Generated by `mise run docs:build`. Do not edit directly. -->',
        `# ${spec.title || 'Path Lookup Index'}`,
        '',
        '| Path | Read |',
        '| --- | --- |',
        ...(rows.length ? rows : ['| *(none yet)* | — |']),
        '',
      ].join('\n');
      generated.set(outPath, body);
    } else if (Array.isArray(spec.match_prefixes) && spec.match_prefixes.length > 0) {
      const matched = docs.filter((d) =>
        spec.match_prefixes.some((prefix) => d.path.startsWith(prefix)),
      );
      for (const d of matched) groupedDocPaths.add(d.path);
      const rows = matched.map(
        (d) => `| ${d.data.read_when} | [${labelOf(d.path)}](${relHref(outPath, d.path)}) |`,
      );
      const body = [
        '<!-- Generated by `mise run docs:build`. Do not edit directly. -->',
        `# ${spec.title || basename(outPath, '.md')}`,
        '',
        '| You are | Read |',
        '| --- | --- |',
        ...(rows.length ? rows : ['| *(none yet)* | — |']),
        '',
      ].join('\n');
      generated.set(outPath, body);
      taskSubindexRows.push(`| ${spec.read_when} | [${basename(outPath)}](${outPath}) |`);
    }
  }

  return { generated, groupedDocPaths, taskSubindexRows, pathsSubindexFile };
}

function renderAgents(subindexInfo) {
  const labelOf = buildLinkLabels([...docs, ...traps]);
  const { groupedDocPaths, taskSubindexRows, pathsSubindexFile } = subindexInfo;

  const directDocs = docs.filter((d) => !groupedDocPaths.has(d.path));
  const byTask = [
    ...taskSubindexRows,
    ...directDocs.map((d) => `| ${d.data.read_when} | [${labelOf(d.path)}](${d.path}) |`),
  ];

  const byPathSection = pathsSubindexFile
    ? [
        '### By the path you are editing',
        '',
        `See the generated full path table in [${basename(pathsSubindexFile)}](${pathsSubindexFile}) and path trap rules in [index.md](${RULES_INDEX}).`,
      ]
    : [
        '### By the path you are editing',
        '',
        '| Path | Read |',
        '| --- | --- |',
        ...(computePathRows(null, labelOf).length
          ? computePathRows(null, labelOf)
          : ['| *(none yet)* | — |']),
      ];

  const checksByDoc = new Map();
  for (const d of docs) {
    const list = (d.data.checks || []).filter(Boolean);
    if (list.length === 0) continue;
    const set = checksByDoc.get(d.path) || new Set();
    for (const c of list) set.add(c);
    checksByDoc.set(d.path, set);
  }
  const byCheck = [...checksByDoc.entries()]
    .map(([doc, set]) => {
      const sorted = [...set].sort((a, b) => a.localeCompare(b));
      return { first: sorted[0], doc, cell: sorted.map((c) => `\`${c}\``).join(', ') };
    })
    .sort((a, b) => a.first.localeCompare(b.first) || a.doc.localeCompare(b.doc))
    .map(({ cell, doc }) => `| ${cell} | [${labelOf(doc)}](${doc}) |`);

  const skillRows = skills.map((s) => `| [\`${s.data.name}\`](${s.path}) | ${s.data.description} |`);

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
    ...byPathSection,
    '',
    '### By the check that failed',
    '',
    '| Check | Read |',
    '| --- | --- |',
    ...(byCheck.length ? byCheck : ['| *(none yet)* | — |']),
    '',
    '### Repository Skills',
    '',
    '| Skill | Purpose |',
    '| --- | --- |',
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
const subindexInfo = renderSubindexes();
const expectedAgents = renderAgents(subindexInfo);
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
  for (const [outPath, content] of subindexInfo.generated.entries()) {
    const full = join(ROOT, outPath);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  writeFileSync(join(ROOT, AGENTS), expectedAgents);
  writeFileSync(join(ROOT, RULES_INDEX), expectedRulesIndex);
  console.log(`Built ${AGENTS} (${agentsBytes} bytes, ${agentsLines} lines), ${RULES_INDEX}, and ${subindexInfo.generated.size} subindex(es) (${docs.length} docs, ${traps.length} traps, ${skills.length} skills).`);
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
if (
  existsSync(join(ROOT, '.github/workflows')) ||
  files.some((f) => f.startsWith('.github/workflows/'))
) {
  fail(MAIN, '.github/workflows/ is forbidden: verification runs locally via `mise run verify`');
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
for (const [outPath, content] of subindexInfo.generated.entries()) {
  const full = join(ROOT, outPath);
  if (!existsSync(full) || readFileSync(full, 'utf8') !== content) {
    fail(RESOLVER, `${outPath} is stale or missing; run \`mise run docs:build\``);
  }
}
const linkCheckedDocs = [
  AGENTS,
  ...subindexInfo.generated.keys(),
  ...files.filter((f) => f.startsWith('docs/') && f.endsWith('.md')),
  ...traps.map((t) => t.path),
  ...skills.map((s) => s.path),
];
for (const rel of [...new Set(linkCheckedDocs)]) {
  const full = join(ROOT, rel);
  if (!existsSync(full)) continue;
  const text = stripCodeForLinkCheck(readFileSync(full, 'utf8'));
  for (const m of text.matchAll(/\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]+)?(?:\s+"[^"]*")?\)/g)) {
    const href = m[1];
    if (/^(https?:|mailto:|file:)/.test(href)) continue;
    const target = resolve(dirname(full), href);
    if (!existsSync(target)) fail(rel, `broken link: ${href}`);
  }
}

if (failures.length) {
  for (const f of failures) console.error(`FAIL [${f.owner}]: ${f.msg}`);
  process.exit(1);
}
console.log(`docs:check OK (${docs.length} docs, ${traps.length} traps, ${skills.length} skills, ${subindexInfo.generated.size} subindexes, AGENTS.md ${agentsBytes} bytes / ${agentsLines} lines).`);
