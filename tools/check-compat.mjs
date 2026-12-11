#!/usr/bin/env node
// Backwards-compatibility static gate for frozen Ring-0 IPC/wire contracts and version lockstep.
// Usage:
//   node tools/check-compat.mjs             # run all compatibility checks against repo
//   node tools/check-compat.mjs --self-test # run synthetic breaking-change self-tests
// Standard-library Node only (zero external dependencies). Wired into `mise run compat:check` / `verify`.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BASELINE_DIR = 'contracts/compat/v0.117/ipc';
const CURRENT_DIR = 'contracts/ipc';
const VERSION_FILE = 'apps/installer/version.txt';
const IPC_CONTRACT_LIB = 'crates/ipc-contract/src/lib.rs';
const PROTOCOL_LIB = 'crates/protocol/src/lib.rs';
const NO_DENY_UNKNOWN_DIRS = ['crates/ipc-contract/src', 'crates/server-contract/src'];

// Explicit registry for capability-gated response enum/union variants added after v0.117
// (Invariant U3: new daemon->client variants must be capability-gated or leniently deserialized
// and logged in an ICR before adding them here).
// Key: "<schema-file>:<json-pointer-path>" -> Set of allowed additive values.
const CAPABILITY_GATED_RESPONSE_VARIANTS = new Map();

function isResponseSchema(filename) {
  return filename.endsWith('-result.schema.json');
}

function resolveRef(node, root, visited = new Set()) {
  if (!node || typeof node !== 'object') return node;
  if (typeof node.$ref === 'string' && node.$ref.startsWith('#/')) {
    if (visited.has(node.$ref)) return node;
    const nextVisited = new Set(visited);
    nextVisited.add(node.$ref);
    const parts = node.$ref
      .slice(2)
      .split('/')
      .map((p) => p.replaceAll('~1', '/').replaceAll('~0', '~'));
    let cur = root;
    for (const part of parts) {
      if (cur && typeof cur === 'object' && part in cur) cur = cur[part];
      else return node;
    }
    const resolved = resolveRef(cur, root, nextVisited);
    if (resolved && typeof resolved === 'object') {
      // Preserve sibling keywords (e.g. default) from referencing node when not shadowed.
      const merged = { ...resolved };
      for (const [k, v] of Object.entries(node)) {
        if (k !== '$ref' && !(k in merged)) merged[k] = v;
      }
      return merged;
    }
    return resolved;
  }
  return node;
}

// Unwrap schemars nullable Option<T> representations:
// 1. { anyOf: [ { $ref: ... }, { type: "null" } ] }
// 2. { oneOf: [ { ... }, { type: "null" } ] }
// 3. { type: ["string", "null"], ... }
function unwrapNullable(rawNode, root) {
  const node = resolveRef(rawNode, root);
  if (!node || typeof node !== 'object') return { nullable: false, inner: node };

  if (Array.isArray(node.type) && node.type.includes('null')) {
    const rest = node.type.filter((t) => t !== 'null');
    const inner = { ...node, type: rest.length === 1 ? rest[0] : rest };
    return { nullable: true, inner };
  }

  for (const key of ['anyOf', 'oneOf']) {
    if (Array.isArray(node[key]) && node[key].length === 2) {
      const branches = node[key].map((b) => resolveRef(b, root));
      const nullIdx = branches.findIndex((b) => b && b.type === 'null' && Object.keys(b).length === 1);
      if (nullIdx !== -1) {
        const other = branches[1 - nullIdx];
        const inner = { ...other };
        if ('default' in node && !('default' in inner)) inner.default = node.default;
        return { nullable: true, inner };
      }
    }
  }

  return { nullable: false, inner: node };
}

function extractStringEnumValues(node, root) {
  if (!node || typeof node !== 'object') return null;
  if (typeof node.const === 'string') return new Set([node.const]);
  if (Array.isArray(node.enum) && node.enum.every((v) => typeof v === 'string')) {
    return new Set(node.enum);
  }
  for (const key of ['oneOf', 'anyOf']) {
    if (Array.isArray(node[key]) && node[key].length > 0) {
      const values = new Set();
      let allStringEnums = true;
      for (const rawBranch of node[key]) {
        const branch = resolveRef(rawBranch, root);
        const sub = extractStringEnumValues(branch, root);
        if (!sub) {
          allStringEnums = false;
          break;
        }
        for (const v of sub) values.add(v);
      }
      if (allStringEnums && values.size > 0) return values;
    }
  }
  return null;
}

function extractTaggedObjectUnion(node, root) {
  const branches = Array.isArray(node?.oneOf) ? node.oneOf : null;
  if (!branches || branches.length === 0) return null;
  const resolved = branches.map((b) => resolveRef(b, root));
  if (!resolved.every((b) => b && b.type === 'object' && b.properties && typeof b.properties === 'object')) {
    return null;
  }
  // Find a common property that has a string `const` in every branch.
  const firstProps = Object.keys(resolved[0].properties);
  for (const prop of firstProps) {
    const map = new Map();
    let ok = true;
    for (const branch of resolved) {
      const field = resolveRef(branch.properties[prop], root);
      if (!field || typeof field.const !== 'string') {
        ok = false;
        break;
      }
      map.set(field.const, branch);
    }
    if (ok && map.size === resolved.length) {
      return { tagKey: prop, variants: map };
    }
  }
  return null;
}

function typeSignature(node) {
  if (!node || typeof node !== 'object') return 'any';
  if (Array.isArray(node.type)) return [...node.type].sort().join('|');
  if (typeof node.type === 'string') return node.type;
  if (Array.isArray(node.oneOf)) return 'oneOf';
  if (Array.isArray(node.anyOf)) return 'anyOf';
  return 'any';
}

export function checkSchemaCompat(baselineRoot, currentRoot, { direction, schemaName }) {
  const errors = [];
  const isResponse = direction === 'response';

  function compare(baseRaw, curRaw, path) {
    const baseWrap = unwrapNullable(baseRaw, baselineRoot);
    const curWrap = unwrapNullable(curRaw, currentRoot);
    const base = baseWrap.inner;
    const cur = curWrap.inner;

    if (!base || typeof base !== 'object') return;
    if (!cur || typeof cur !== 'object') {
      errors.push(`${schemaName} ${path}: schema missing or non-object`);
      return;
    }

    // Direction-aware nullability:
    // - Request: narrowing T|null -> T breaks old clients sending null.
    // - Response: widening T -> T|null breaks old clients expecting non-null T.
    if (!isResponse && baseWrap.nullable && !curWrap.nullable) {
      errors.push(`${schemaName} ${path}: request field narrowed from nullable to non-null`);
    }
    if (isResponse && !baseWrap.nullable && curWrap.nullable) {
      errors.push(`${schemaName} ${path}: response field widened from non-null to nullable`);
    }

    // String enums (including schemars oneOf of enum/const branches)
    const baseEnum = extractStringEnumValues(base, baselineRoot);
    const curEnum = extractStringEnumValues(cur, currentRoot);
    if (baseEnum) {
      if (!curEnum) {
        errors.push(`${schemaName} ${path}: enum changed to non-enum (${typeSignature(cur)})`);
        return;
      }
      for (const val of baseEnum) {
        if (!curEnum.has(val)) {
          errors.push(`${schemaName} ${path}: removed enum value "${val}"`);
        }
      }
      if (isResponse) {
        const allowKey = `${schemaName}:${path}`;
        const allowed = CAPABILITY_GATED_RESPONSE_VARIANTS.get(allowKey) || new Set();
        for (const val of curEnum) {
          if (!baseEnum.has(val) && !allowed.has(val)) {
            errors.push(
              `${schemaName} ${path}: added un-gated response enum value "${val}" (Invariant U3: gate behind client capability or register in CAPABILITY_GATED_RESPONSE_VARIANTS)`
            );
          }
        }
      }
      return;
    }

    // Tagged object unions (e.g. WaitResult, ContentRef)
    const baseUnion = extractTaggedObjectUnion(base, baselineRoot);
    const curUnion = extractTaggedObjectUnion(cur, currentRoot);
    if (baseUnion) {
      if (!curUnion || curUnion.tagKey !== baseUnion.tagKey) {
        errors.push(`${schemaName} ${path}: tagged union discriminator changed (expected "${baseUnion.tagKey}")`);
        return;
      }
      for (const [tag, baseBranch] of baseUnion.variants.entries()) {
        const curBranch = curUnion.variants.get(tag);
        if (!curBranch) {
          errors.push(`${schemaName} ${path}: removed union variant ${baseUnion.tagKey}="${tag}"`);
          continue;
        }
        compare(baseBranch, curBranch, `${path}[${baseUnion.tagKey}=${tag}]`);
      }
      if (isResponse) {
        const allowKey = `${schemaName}:${path}`;
        const allowed = CAPABILITY_GATED_RESPONSE_VARIANTS.get(allowKey) || new Set();
        for (const tag of curUnion.variants.keys()) {
          if (!baseUnion.variants.has(tag) && !allowed.has(tag)) {
            errors.push(
              `${schemaName} ${path}: added un-gated response union variant ${curUnion.tagKey}="${tag}" (Invariant U3)`
            );
          }
        }
      }
      return;
    }

    // Core type check
    const baseType = typeSignature(base);
    const curType = typeSignature(cur);
    if (baseType !== curType) {
      errors.push(`${schemaName} ${path}: type changed from "${baseType}" to "${curType}"`);
      return;
    }

    // Objects
    if (baseType === 'object') {
      const baseProps = base.properties || {};
      const curProps = cur.properties || {};
      const baseReq = new Set(base.required || []);
      const curReq = new Set(cur.required || []);

      if (cur.additionalProperties === false && base.additionalProperties !== false) {
        errors.push(`${schemaName} ${path}: additionalProperties tightened to false (breaks forward compatibility)`);
      }
      if (
        base.additionalProperties &&
        typeof base.additionalProperties === 'object' &&
        cur.additionalProperties &&
        typeof cur.additionalProperties === 'object'
      ) {
        compare(base.additionalProperties, cur.additionalProperties, `${path}.*`);
      }

      // Every baseline property must remain present and compatible
      for (const [prop, basePropSchema] of Object.entries(baseProps)) {
        if (!(prop in curProps)) {
          errors.push(`${schemaName} ${path}.${prop}: removed property`);
          continue;
        }
        compare(basePropSchema, curProps[prop], `${path}.${prop}`);
      }

      // Newly required properties break older senders (requests) OR N+1 clients talking to N-1 daemons (responses)
      for (const prop of curReq) {
        if (!baseReq.has(prop)) {
          errors.push(`${schemaName} ${path}.${prop}: newly required field (must be optional with #[serde(default)])`);
        }
      }

      // Dropping a baseline required field on a response breaks older clients expecting it
      if (isResponse) {
        for (const prop of baseReq) {
          if (!curReq.has(prop)) {
            errors.push(`${schemaName} ${path}.${prop}: baseline required response field became optional`);
          }
        }
      }
    }

    // Arrays & tuples
    if (baseType === 'array') {
      if (base.items && cur.items) {
        compare(base.items, cur.items, `${path}[]`);
      } else if (base.items && !cur.items) {
        errors.push(`${schemaName} ${path}: array items schema removed`);
      }
      if (Array.isArray(base.prefixItems)) {
        if (!Array.isArray(cur.prefixItems) || cur.prefixItems.length !== base.prefixItems.length) {
          errors.push(`${schemaName} ${path}: tuple prefixItems length changed`);
        } else {
          for (let i = 0; i < base.prefixItems.length; i += 1) {
            compare(base.prefixItems[i], cur.prefixItems[i], `${path}[${i}]`);
          }
        }
      }
    }
  }

  compare(baselineRoot, currentRoot, '$');
  return errors;
}

export function stripRustComments(source) {
  let out = '';
  let i = 0;
  let inString = false;
  let inLineComment = false;
  let blockDepth = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out += '\n';
      }
      i += 1;
      continue;
    }
    if (blockDepth > 0) {
      if (ch === '/' && next === '*') {
        blockDepth += 1;
        i += 2;
      } else if (ch === '*' && next === '/') {
        blockDepth -= 1;
        i += 2;
      } else {
        if (ch === '\n') out += '\n';
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      inLineComment = true;
      i += 2;
      continue;
    }
    if (ch === '/' && next === '*') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function hasDenyUnknownFields(rustSource) {
  return /\bdeny_unknown_fields\b/.test(stripRustComments(rustSource));
}

export function isValidReleaseVersion(raw) {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\n') || trimmed.includes('\r')) return false;
  return /^(0\.\d{3,}|[1-9]\d*\.\d+\.\d+)$/.test(trimmed);
}

function walkRustFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walkRustFiles(full, out);
    else if (entry.name.endsWith('.rs')) out.push(full);
  }
  return out.sort();
}

function runSelfTests() {
  const failures = [];
  const expectPass = (label, base, cur, direction) => {
    const errs = checkSchemaCompat(base, cur, { direction, schemaName: label });
    if (errs.length > 0) failures.push(`${label}: expected PASS, got: ${errs.join('; ')}`);
  };
  const expectFail = (label, base, cur, direction, needle) => {
    const errs = checkSchemaCompat(base, cur, { direction, schemaName: label });
    if (errs.length === 0) {
      failures.push(`${label}: expected FAIL containing "${needle}", got PASS`);
    } else if (needle && !errs.some((e) => e.includes(needle))) {
      failures.push(`${label}: expected error containing "${needle}", got: ${errs.join('; ')}`);
    }
  };

  const baseReq = {
    $defs: {
      Mode: { enum: ['ask', 'inform'], type: 'string' },
    },
    type: 'object',
    properties: {
      peer: { type: 'string' },
      mode: { $ref: '#/$defs/Mode' },
      wait_s: { type: ['integer', 'null'] },
    },
    required: ['peer'],
  };

  // 1. Identical
  expectPass('identical-req', baseReq, structuredClone(baseReq), 'request');

  // 2. Additive optional field (request + response)
  const addOpt = structuredClone(baseReq);
  addOpt.properties.guidance = { type: ['string', 'null'] };
  expectPass('additive-opt-req', baseReq, addOpt, 'request');
  expectPass('additive-opt-res', baseReq, addOpt, 'response');

  // 3. Removed property
  const remProp = structuredClone(baseReq);
  delete remProp.properties.mode;
  expectFail('removed-prop-req', baseReq, remProp, 'request', 'removed property');
  expectFail('removed-prop-res', baseReq, remProp, 'response', 'removed property');

  // 4. Type change
  const typeChg = structuredClone(baseReq);
  typeChg.properties.peer = { type: 'integer' };
  expectFail('type-change-req', baseReq, typeChg, 'request', 'type changed');
  expectFail('type-change-res', baseReq, typeChg, 'response', 'type changed');

  // 5. New required field
  const newReq = structuredClone(baseReq);
  newReq.properties.extra = { type: 'string' };
  newReq.required.push('extra');
  expectFail('new-required-req', baseReq, newReq, 'request', 'newly required');
  expectFail('new-required-res', baseReq, newReq, 'response', 'newly required');

  // 6. Direction-aware required relaxation
  const relaxReq = structuredClone(baseReq);
  relaxReq.required = [];
  expectPass('relax-required-req', baseReq, relaxReq, 'request');
  expectFail('relax-required-res', baseReq, relaxReq, 'response', 'baseline required response field');

  // 7. Direction-aware nullability
  const widenNull = structuredClone(baseReq);
  widenNull.properties.peer = { type: ['string', 'null'] };
  expectPass('widen-null-req', baseReq, widenNull, 'request');
  expectFail('widen-null-res', baseReq, widenNull, 'response', 'widened from non-null to nullable');

  const narrowNull = structuredClone(baseReq);
  narrowNull.properties.wait_s = { type: 'integer' };
  expectFail('narrow-null-req', baseReq, narrowNull, 'request', 'narrowed from nullable to non-null');
  expectPass('narrow-null-res', baseReq, narrowNull, 'response');

  // 8. Enum changes (plain enum + schemars oneOf enum/const)
  const remEnum = structuredClone(baseReq);
  remEnum.$defs.Mode.enum = ['ask'];
  expectFail('removed-enum-req', baseReq, remEnum, 'request', 'removed enum value "inform"');
  expectFail('removed-enum-res', baseReq, remEnum, 'response', 'removed enum value "inform"');

  const addEnum = structuredClone(baseReq);
  addEnum.$defs.Mode.enum = ['ask', 'inform', 'handoff'];
  expectPass('added-enum-req', baseReq, addEnum, 'request');
  expectFail('added-enum-res', baseReq, addEnum, 'response', 'added un-gated response enum value');

  const schemarsEnumBase = {
    oneOf: [
      { enum: ['a', 'b'], type: 'string' },
      { const: 'c', type: 'string' },
    ],
  };
  const schemarsEnumRem = {
    oneOf: [{ enum: ['a', 'b'], type: 'string' }],
  };
  expectFail('schemars-enum-rem', schemarsEnumBase, schemarsEnumRem, 'response', 'removed enum value "c"');

  // 9. Tagged union (WaitResult-style)
  const unionBase = {
    oneOf: [
      {
        type: 'object',
        properties: { outcome: { const: 'ready', type: 'string' }, delivery: { type: 'string' } },
        required: ['outcome', 'delivery'],
      },
      {
        type: 'object',
        properties: { outcome: { const: 'idle', type: 'string' } },
        required: ['outcome'],
      },
    ],
  };
  const unionAddField = structuredClone(unionBase);
  unionAddField.oneOf[0].properties.guidance = { type: ['string', 'null'] };
  expectPass('union-add-opt-field', unionBase, unionAddField, 'response');

  const unionRemBranch = { oneOf: [structuredClone(unionBase.oneOf[0])] };
  expectFail('union-rem-branch', unionBase, unionRemBranch, 'response', 'removed union variant outcome="idle"');

  const unionAddBranch = structuredClone(unionBase);
  unionAddBranch.oneOf.push({
    type: 'object',
    properties: { outcome: { const: 'restarting', type: 'string' } },
    required: ['outcome'],
  });
  expectFail('union-add-branch-res', unionBase, unionAddBranch, 'response', 'added un-gated response union variant');
  expectPass('union-add-branch-req', unionBase, unionAddBranch, 'request');

  // 10. additionalProperties: false tightening
  const tightAdditional = structuredClone(baseReq);
  tightAdditional.additionalProperties = false;
  expectFail('additional-props-false', baseReq, tightAdditional, 'request', 'additionalProperties tightened');

  // 11. deny_unknown_fields & version.txt helpers
  if (hasDenyUnknownFields('// Never add #[serde(deny_unknown_fields)] here\npub struct Ok;\n')) {
    failures.push('stripRustComments: false-positived on line comment');
  }
  if (hasDenyUnknownFields('/* deny_unknown_fields */\npub struct Ok;\n')) {
    failures.push('stripRustComments: false-positived on block comment');
  }
  if (!hasDenyUnknownFields('#[serde(deny_unknown_fields)]\npub struct Bad;\n')) {
    failures.push('hasDenyUnknownFields: missed real attribute');
  }
  if (!isValidReleaseVersion('0.117\n') || !isValidReleaseVersion('1.2.3\n')) {
    failures.push('isValidReleaseVersion: rejected valid version');
  }
  if (isValidReleaseVersion('v0.117') || isValidReleaseVersion('0.1') || isValidReleaseVersion('')) {
    failures.push('isValidReleaseVersion: accepted invalid version');
  }

  if (failures.length > 0) {
    for (const f of failures) console.error(`FAIL [check-compat --self-test]: ${f}`);
    process.exit(1);
  }
  console.log('check-compat --self-test OK (all synthetic breaking-change and helper checks verified).');
}

function runRepoChecks() {
  const failures = [];

  // 1. Direction-aware schema compatibility against frozen v0.117 IPC baseline
  const baselineAbs = join(ROOT, BASELINE_DIR);
  const currentAbs = join(ROOT, CURRENT_DIR);
  if (!existsSync(baselineAbs)) {
    failures.push(`missing baseline directory ${BASELINE_DIR}`);
  } else {
    const baselineFiles = readdirSync(baselineAbs)
      .filter((f) => f.endsWith('.schema.json'))
      .sort();
    if (baselineFiles.length === 0) {
      failures.push(`no baseline *.schema.json files found in ${BASELINE_DIR}`);
    }
    for (const file of baselineFiles) {
      const curFile = join(currentAbs, file);
      if (!existsSync(curFile)) {
        failures.push(`baseline schema deleted from ${CURRENT_DIR}: ${file}`);
        continue;
      }
      const baseJson = JSON.parse(readFileSync(join(baselineAbs, file), 'utf8'));
      const curJson = JSON.parse(readFileSync(curFile, 'utf8'));
      const direction = isResponseSchema(file) ? 'response' : 'request';
      const errs = checkSchemaCompat(baseJson, curJson, { direction, schemaName: file });
      failures.push(...errs);
    }
  }

  // 2. Zero #[serde(deny_unknown_fields)] in ipc-contract and server-contract
  for (const relDir of NO_DENY_UNKNOWN_DIRS) {
    const absDir = join(ROOT, relDir);
    if (!existsSync(absDir)) {
      failures.push(`missing contract source directory ${relDir}`);
      continue;
    }
    for (const rsFile of walkRustFiles(absDir)) {
      const src = readFileSync(rsFile, 'utf8');
      if (hasDenyUnknownFields(src)) {
        failures.push(
          `${relative(ROOT, rsFile)}: contains deny_unknown_fields (forbidden by Invariant U3 for rolling compatibility)`
        );
      }
    }
  }

  // 3. Frozen IPC_VERSION = 1 and PROTOCOL_VERSION = 1
  const ipcLibPath = join(ROOT, IPC_CONTRACT_LIB);
  if (!existsSync(ipcLibPath)) {
    failures.push(`missing ${IPC_CONTRACT_LIB}`);
  } else {
    const src = stripRustComments(readFileSync(ipcLibPath, 'utf8'));
    if (!/\bpub\s+const\s+IPC_VERSION\s*:\s*u16\s*=\s*1\s*;/.test(src)) {
      failures.push(`${IPC_CONTRACT_LIB}: IPC_VERSION must remain \`pub const IPC_VERSION: u16 = 1;\` (human gate H-011)`);
    }
  }

  const protoLibPath = join(ROOT, PROTOCOL_LIB);
  if (!existsSync(protoLibPath)) {
    failures.push(`missing ${PROTOCOL_LIB}`);
  } else {
    const src = stripRustComments(readFileSync(protoLibPath, 'utf8'));
    if (!/\bpub\s+const\s+PROTOCOL_VERSION\s*:\s*u16\s*=\s*1\s*;/.test(src)) {
      failures.push(
        `${PROTOCOL_LIB}: PROTOCOL_VERSION must remain \`pub const PROTOCOL_VERSION: u16 = 1;\` (human gate H-011)`
      );
    }
  }

  // 4. Valid apps/installer/version.txt
  const versionPath = join(ROOT, VERSION_FILE);
  if (!existsSync(versionPath)) {
    failures.push(`missing ${VERSION_FILE}`);
  } else {
    const raw = readFileSync(versionPath, 'utf8');
    if (!isValidReleaseVersion(raw)) {
      failures.push(`${VERSION_FILE}: invalid release version ${JSON.stringify(raw.trim())} (expected 0.NNN or X.Y.Z without leading v)`);
    }
  }

  if (failures.length > 0) {
    for (const f of failures) console.error(`FAIL [check-compat]: ${f}`);
    process.exit(1);
  }

  const count = readdirSync(baselineAbs).filter((f) => f.endsWith('.schema.json')).length;
  const ver = readFileSync(versionPath, 'utf8').trim();
  console.log(
    `check-compat OK (${count} v0.117 IPC schemas checked, zero deny_unknown_fields, IPC_VERSION=1, PROTOCOL_VERSION=1, version=${ver}).`
  );
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (process.argv.includes('--self-test')) {
    runSelfTests();
  } else {
    runRepoChecks();
  }
}
