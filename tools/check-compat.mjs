#!/usr/bin/env node
// Backwards-compatibility static gate for frozen Ring-0 IPC/wire contracts and version lockstep.
// Usage:
//   node tools/check-compat.mjs             # run all compatibility checks against repo
//   node tools/check-compat.mjs --self-test # run synthetic breaking-change self-tests
// Standard-library Node only (zero external dependencies). Wired into `mise run compat:check` / `verify`.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPAT_ROOT = 'contracts/compat';
const REQUIRED_BASELINES = ['v0.117', 'v0.121', 'v0.153'];
const VERSION_FILE = 'apps/installer/version.txt';
const IPC_CONTRACT_LIB = 'crates/ipc-contract/src/lib.rs';
const PROTOCOL_LIB = 'crates/protocol/src/lib.rs';
const BRAND_LIB = 'crates/brand/src/lib.rs';
const NO_DENY_UNKNOWN_DIRS = ['crates/ipc-contract/src', 'crates/server-contract/src'];

// Explicit registry for capability-gated response enum/union variants added after a baseline
// (Invariant U3: new daemon->client variants must be capability-gated or leniently deserialized
// and logged in an ICR before adding them here).
// Key: "<schema-file>:<json-pointer-path>" -> Set of allowed additive values.
const CAPABILITY_GATED_RESPONSE_VARIANTS = new Map();

function schemaDirections(kind, filename) {
  if (kind === 'ipc') {
    if (filename.endsWith('-result.schema.json') || filename === 'guidance-bundle.schema.json') {
      return ['response'];
    }
    return ['request'];
  }
  if (kind === 'server') {
    if (filename === 'connect-grant.schema.json' || filename === 'relay-client.schema.json') {
      return ['request'];
    }
    if (filename === 'user-settings.schema.json') {
      return ['request', 'response'];
    }
    return ['response'];
  }
  return ['request', 'response'];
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

const INTEGER_FORMAT_BOUNDS = Object.freeze({
  uint8: { min: 0n, max: 255n },
  uint16: { min: 0n, max: 65535n },
  uint32: { min: 0n, max: 4294967295n },
  uint64: { min: 0n, max: 18446744073709551615n },
  int8: { min: -128n, max: 127n },
  int16: { min: -32768n, max: 32767n },
  int32: { min: -2147483648n, max: 2147483647n },
  int64: { min: -9223372036854775808n, max: 9223372036854775807n },
  uint: { min: 0n, max: null },
});

function effectiveIntegerBounds(node) {
  const fmt = typeof node.format === 'string' ? INTEGER_FORMAT_BOUNDS[node.format] : null;
  let min = fmt ? fmt.min : null;
  let max = fmt ? fmt.max : null;
  if (typeof node.minimum === 'number' && Number.isFinite(node.minimum)) {
    const explicitMin = BigInt(Math.ceil(node.minimum));
    min = min === null || explicitMin > min ? explicitMin : min;
  }
  if (typeof node.maximum === 'number' && Number.isFinite(node.maximum)) {
    const explicitMax = BigInt(Math.floor(node.maximum));
    max = max === null || explicitMax < max ? explicitMax : max;
  }
  return { min, max };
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

    // Newly introduced scalar enum/const restriction on a previously unconstrained request string
    // breaks older clients sending other valid values (`astra-49`).
    if (!baseEnum && curEnum && !isResponse) {
      errors.push(
        `${schemaName} ${path}: request string narrowed to closed enum/const (${[...curEnum].join(', ')})`
      );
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

    // Directional numeric and string bounds (`astra-49`, `AST-043`):
    // - Request: tightening bounds (higher min / lower max / adding bound) rejects old client payloads.
    // - Response: loosening bounds (lower min / higher max / removing bound) produces values old clients reject.
    if (baseType === 'integer') {
      const baseBounds = effectiveIntegerBounds(base);
      const curBounds = effectiveIntegerBounds(cur);
      if (!isResponse && curBounds.min !== null && (baseBounds.min === null || curBounds.min > baseBounds.min)) {
        errors.push(`${schemaName} ${path}: request minimum tightened (${baseBounds.min ?? 'none'} -> ${curBounds.min})`);
      }
      if (isResponse && baseBounds.min !== null && (curBounds.min === null || curBounds.min < baseBounds.min)) {
        errors.push(`${schemaName} ${path}: response minimum loosened (${baseBounds.min} -> ${curBounds.min ?? 'none'})`);
      }

      if (!isResponse && curBounds.max !== null && (baseBounds.max === null || curBounds.max < baseBounds.max)) {
        errors.push(`${schemaName} ${path}: request maximum tightened (${baseBounds.max ?? 'none'} -> ${curBounds.max})`);
      }
      if (isResponse && baseBounds.max !== null && (curBounds.max === null || curBounds.max > baseBounds.max)) {
        errors.push(`${schemaName} ${path}: response maximum loosened (${baseBounds.max} -> ${curBounds.max ?? 'none'})`);
      }
    } else if (baseType === 'number') {
      const baseMin = typeof base.minimum === 'number' ? base.minimum : null;
      const curMin = typeof cur.minimum === 'number' ? cur.minimum : null;
      if (!isResponse && curMin !== null && (baseMin === null || curMin > baseMin)) {
        errors.push(`${schemaName} ${path}: request minimum tightened (${baseMin ?? 'none'} -> ${curMin})`);
      }
      if (isResponse && baseMin !== null && (curMin === null || curMin < baseMin)) {
        errors.push(`${schemaName} ${path}: response minimum loosened (${baseMin} -> ${curMin ?? 'none'})`);
      }

      const baseMax = typeof base.maximum === 'number' ? base.maximum : null;
      const curMax = typeof cur.maximum === 'number' ? cur.maximum : null;
      if (!isResponse && curMax !== null && (baseMax === null || curMax < baseMax)) {
        errors.push(`${schemaName} ${path}: request maximum tightened (${baseMax ?? 'none'} -> ${curMax})`);
      }
      if (isResponse && baseMax !== null && (curMax === null || curMax > baseMax)) {
        errors.push(`${schemaName} ${path}: response maximum loosened (${baseMax} -> ${curMax ?? 'none'})`);
      }
    }

    if (baseType === 'string') {
      const baseMinLen = typeof base.minLength === 'number' ? base.minLength : null;
      const curMinLen = typeof cur.minLength === 'number' ? cur.minLength : null;
      if (!isResponse && curMinLen !== null && (baseMinLen === null || curMinLen > baseMinLen)) {
        errors.push(`${schemaName} ${path}: request minLength tightened (${baseMinLen ?? 'none'} -> ${curMinLen})`);
      }
      if (isResponse && baseMinLen !== null && (curMinLen === null || curMinLen < baseMinLen)) {
        errors.push(`${schemaName} ${path}: response minLength loosened (${baseMinLen} -> ${curMinLen ?? 'none'})`);
      }

      const baseMaxLen = typeof base.maxLength === 'number' ? base.maxLength : null;
      const curMaxLen = typeof cur.maxLength === 'number' ? cur.maxLength : null;
      if (!isResponse && curMaxLen !== null && (baseMaxLen === null || curMaxLen < baseMaxLen)) {
        errors.push(`${schemaName} ${path}: request maxLength tightened (${baseMaxLen ?? 'none'} -> ${curMaxLen})`);
      }
      if (isResponse && baseMaxLen !== null && (curMaxLen === null || curMaxLen > baseMaxLen)) {
        errors.push(`${schemaName} ${path}: response maxLength loosened (${baseMaxLen} -> ${curMaxLen ?? 'none'})`);
      }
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
      const baseMinItems = typeof base.minItems === 'number' ? base.minItems : null;
      const curMinItems = typeof cur.minItems === 'number' ? cur.minItems : null;
      if (!isResponse && curMinItems !== null && (baseMinItems === null || curMinItems > baseMinItems)) {
        errors.push(`${schemaName} ${path}: request minItems tightened (${baseMinItems ?? 'none'} -> ${curMinItems})`);
      }
      if (isResponse && baseMinItems !== null && (curMinItems === null || curMinItems < baseMinItems)) {
        errors.push(`${schemaName} ${path}: response minItems loosened (${baseMinItems} -> ${curMinItems ?? 'none'})`);
      }

      const baseMaxItems = typeof base.maxItems === 'number' ? base.maxItems : null;
      const curMaxItems = typeof cur.maxItems === 'number' ? cur.maxItems : null;
      if (!isResponse && curMaxItems !== null && (baseMaxItems === null || curMaxItems < baseMaxItems)) {
        errors.push(`${schemaName} ${path}: request maxItems tightened (${baseMaxItems ?? 'none'} -> ${curMaxItems})`);
      }
      if (isResponse && baseMaxItems !== null && (curMaxItems === null || curMaxItems > baseMaxItems)) {
        errors.push(`${schemaName} ${path}: response maxItems loosened (${baseMaxItems} -> ${curMaxItems ?? 'none'})`);
      }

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
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\n') || trimmed.includes('\r')) return false;
  // Strict single-line 0.NNN format matching crates/brand/build.rs and apps/installer/version.txt (`astra-50`).
  return /^0\.[0-9]{3}$/.test(trimmed);
}

export function verifyBaselineManifest(baseAbsDir, baselineLabel) {
  const errors = [];
  const manifestPath = join(baseAbsDir, 'manifest.sha256');
  if (!existsSync(manifestPath)) {
    return [`${baselineLabel}: missing manifest.sha256 integrity file`];
  }
  const lines = readFileSync(manifestPath, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length === 0) {
    return [`${baselineLabel}: manifest.sha256 is empty`];
  }

  const expected = new Map();
  for (const line of lines) {
    const match = /^([0-9a-f]{64})  ([a-z]+\/[a-z0-9._-]+\.schema\.json)$/.exec(line);
    if (!match) {
      errors.push(`${baselineLabel}: malformed manifest.sha256 line: ${JSON.stringify(line)}`);
      continue;
    }
    const [, hash, rel] = match;
    if (expected.has(rel)) {
      errors.push(`${baselineLabel}: duplicate entry in manifest.sha256: ${rel}`);
      continue;
    }
    expected.set(rel, hash);
  }

  const actualFiles = new Set();
  for (const sub of ['ipc', 'server', 'wire']) {
    const subDir = join(baseAbsDir, sub);
    if (!existsSync(subDir)) continue;
    for (const file of readdirSync(subDir).filter((f) => f.endsWith('.schema.json')).sort()) {
      actualFiles.add(`${sub}/${file}`);
    }
  }

  for (const [rel, wantHash] of expected.entries()) {
    const full = join(baseAbsDir, rel);
    if (!existsSync(full)) {
      errors.push(`${baselineLabel}: manifest.sha256 entry missing on disk: ${rel}`);
      continue;
    }
    const gotHash = createHash('sha256').update(readFileSync(full)).digest('hex');
    if (gotHash !== wantHash) {
      errors.push(
        `${baselineLabel}: baseline schema ${rel} was modified (expected sha256 ${wantHash}, got ${gotHash})`
      );
    }
  }

  for (const rel of actualFiles) {
    if (!expected.has(rel)) {
      errors.push(`${baselineLabel}: unlisted baseline schema not in manifest.sha256: ${rel}`);
    }
  }

  return errors;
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

  // 11. Newly introduced scalar enum + directional numeric/string constraints (`astra-49`)
  const scalarEnumReq = structuredClone(baseReq);
  scalarEnumReq.properties.peer = { type: 'string', enum: ['alice', 'bob'] };
  expectFail('new-scalar-enum-req', baseReq, scalarEnumReq, 'request', 'narrowed to closed enum/const');
  expectPass('new-scalar-enum-res', baseReq, scalarEnumReq, 'response');

  const boundsBase = {
    type: 'object',
    properties: {
      count: { type: 'integer', minimum: 0, maximum: 100 },
      label: { type: 'string', minLength: 1, maxLength: 64 },
    },
    required: ['count', 'label'],
  };
  const tightBounds = structuredClone(boundsBase);
  tightBounds.properties.count.minimum = 1;
  tightBounds.properties.count.maximum = 50;
  tightBounds.properties.label.minLength = 2;
  tightBounds.properties.label.maxLength = 32;
  expectFail('bounds-tight-req', boundsBase, tightBounds, 'request', 'request minimum tightened');
  expectPass('bounds-tight-res', boundsBase, tightBounds, 'response');

  const looseBounds = structuredClone(boundsBase);
  looseBounds.properties.count.minimum = -1;
  looseBounds.properties.count.maximum = 200;
  looseBounds.properties.label.minLength = 0;
  looseBounds.properties.label.maxLength = 128;
  expectPass('bounds-loose-req', boundsBase, looseBounds, 'request');
  expectFail('bounds-loose-res', boundsBase, looseBounds, 'response', 'response minimum loosened');

  // 11b. Schemars integer format widths (BigInt lossless) & array minItems/maxItems (`AST-043`)
  const fmtBase = {
    type: 'object',
    properties: {
      u32: { type: 'integer', format: 'uint32' },
      u64: { type: 'integer', format: 'uint64' },
      i64: { type: 'integer', format: 'int64' },
      tags: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 10 },
    },
    required: ['u32', 'u64', 'i64', 'tags'],
  };
  // Request narrowing uint64 -> uint32 (tighter max) and int64 -> uint64 (tighter min)
  const fmtNarrowReq = structuredClone(fmtBase);
  fmtNarrowReq.properties.u64.format = 'uint32';
  expectFail('int-fmt-u64-to-u32-req', fmtBase, fmtNarrowReq, 'request', 'request maximum tightened');
  expectPass('int-fmt-u64-to-u32-res', fmtBase, fmtNarrowReq, 'response');

  const fmtSignNarrow = structuredClone(fmtBase);
  fmtSignNarrow.properties.i64.format = 'uint64';
  expectFail('int-fmt-i64-to-u64-req', fmtBase, fmtSignNarrow, 'request', 'request minimum tightened');
  expectFail('int-fmt-i64-to-u64-res', fmtBase, fmtSignNarrow, 'response', 'response maximum loosened');

  // Response widening uint32 -> uint64 (looser max) and uint64 -> int64 (looser min)
  const fmtWidenRes = structuredClone(fmtBase);
  fmtWidenRes.properties.u32.format = 'uint64';
  expectPass('int-fmt-u32-to-u64-req', fmtBase, fmtWidenRes, 'request');
  expectFail('int-fmt-u32-to-u64-res', fmtBase, fmtWidenRes, 'response', 'response maximum loosened');

  const fmtU64ToI64 = structuredClone(fmtBase);
  fmtU64ToI64.properties.u64.format = 'int64';
  expectFail('int-fmt-u64-to-i64-req', fmtBase, fmtU64ToI64, 'request', 'request maximum tightened');
  expectFail('int-fmt-u64-to-i64-res', fmtBase, fmtU64ToI64, 'response', 'response minimum loosened');

  // Array minItems / maxItems directional checks
  const arrTight = structuredClone(fmtBase);
  arrTight.properties.tags.minItems = 2;
  arrTight.properties.tags.maxItems = 5;
  expectFail('array-bounds-tight-req', fmtBase, arrTight, 'request', 'request minItems tightened');
  expectPass('array-bounds-tight-res', fmtBase, arrTight, 'response');

  const arrLoose = structuredClone(fmtBase);
  arrLoose.properties.tags.minItems = 0;
  arrLoose.properties.tags.maxItems = 20;
  expectPass('array-bounds-loose-req', fmtBase, arrLoose, 'request');
  expectFail('array-bounds-loose-res', fmtBase, arrLoose, 'response', 'response minItems loosened');

  const arrMaxTight = structuredClone(fmtBase);
  arrMaxTight.properties.tags.maxItems = 8;
  expectFail('array-max-tight-req', fmtBase, arrMaxTight, 'request', 'request maxItems tightened');
  expectPass('array-max-tight-res', fmtBase, arrMaxTight, 'response');

  const arrMaxLoose = structuredClone(fmtBase);
  arrMaxLoose.properties.tags.maxItems = 16;
  expectPass('array-max-loose-req', fmtBase, arrMaxLoose, 'request');
  expectFail('array-max-loose-res', fmtBase, arrMaxLoose, 'response', 'response maxItems loosened');

  // 12. deny_unknown_fields & strict version.txt helpers (`astra-50`)
  if (hasDenyUnknownFields('// Never add #[serde(deny_unknown_fields)] here\npub struct Ok;\n')) {
    failures.push('stripRustComments: false-positived on line comment');
  }
  if (hasDenyUnknownFields('/* deny_unknown_fields */\npub struct Ok;\n')) {
    failures.push('stripRustComments: false-positived on block comment');
  }
  if (!hasDenyUnknownFields('#[serde(deny_unknown_fields)]\npub struct Bad;\n')) {
    failures.push('hasDenyUnknownFields: missed real attribute');
  }
  if (!isValidReleaseVersion('0.121\n') || !isValidReleaseVersion('0.117')) {
    failures.push('isValidReleaseVersion: rejected valid 0.NNN version');
  }
  for (const badVer of ['v0.121', '0.1', '0.12', '0.1210', '1.2.3', '0.121\n0.122', '']) {
    if (isValidReleaseVersion(badVer)) {
      failures.push(`isValidReleaseVersion: accepted invalid version ${JSON.stringify(badVer)}`);
    }
  }

  // 13. verifyBaselineManifest integrity check (valid, tampered, missing, extra) (`astra-49`)
  const tmpBase = mkdtempSync(join(tmpdir(), 'agentchat-compat-selftest-'));
  try {
    mkdirSync(join(tmpBase, 'ipc'), { recursive: true });
    const content = '{"type":"object"}\n';
    const sha = createHash('sha256').update(content).digest('hex');
    writeFileSync(join(tmpBase, 'ipc/hello.schema.json'), content);
    writeFileSync(join(tmpBase, 'manifest.sha256'), `${sha}  ipc/hello.schema.json\n`);
    if (verifyBaselineManifest(tmpBase, 'selftest').length !== 0) {
      failures.push('verifyBaselineManifest: rejected valid manifest');
    }
    // Tampered content
    writeFileSync(join(tmpBase, 'ipc/hello.schema.json'), '{"type":"string"}\n');
    if (!verifyBaselineManifest(tmpBase, 'selftest').some((e) => e.includes('was modified'))) {
      failures.push('verifyBaselineManifest: missed tampered schema');
    }
    writeFileSync(join(tmpBase, 'ipc/hello.schema.json'), content);
    // Unlisted extra file
    writeFileSync(join(tmpBase, 'ipc/extra.schema.json'), content);
    if (!verifyBaselineManifest(tmpBase, 'selftest').some((e) => e.includes('unlisted baseline schema'))) {
      failures.push('verifyBaselineManifest: missed unlisted schema');
    }
    rmSync(join(tmpBase, 'ipc/extra.schema.json'));
    // Missing listed file
    rmSync(join(tmpBase, 'ipc/hello.schema.json'));
    if (!verifyBaselineManifest(tmpBase, 'selftest').some((e) => e.includes('missing on disk'))) {
      failures.push('verifyBaselineManifest: missed deleted schema');
    }
  } finally {
    rmSync(tmpBase, { recursive: true, force: true });
  }

  if (failures.length > 0) {
    for (const f of failures) console.error(`FAIL [check-compat --self-test]: ${f}`);
    process.exit(1);
  }
  console.log('check-compat --self-test OK (all synthetic breaking-change and helper checks verified).');
}

function runRepoChecks() {
  const failures = [];
  let totalSchemasChecked = 0;

  // 1. Direction-aware schema compatibility + manifest integrity against ALL frozen compat baselines
  const compatRootAbs = join(ROOT, COMPAT_ROOT);
  if (!existsSync(compatRootAbs)) {
    failures.push(`missing compat baseline root ${COMPAT_ROOT}`);
  } else {
    const baselines = readdirSync(compatRootAbs, { withFileTypes: true })
      .filter((e) => e.isDirectory() && /^v0\.[0-9]{3}$/.test(e.name))
      .map((e) => e.name)
      .sort();

    for (const reqBaseline of REQUIRED_BASELINES) {
      if (!baselines.includes(reqBaseline)) {
        failures.push(`missing required compat baseline directory ${COMPAT_ROOT}/${reqBaseline}`);
      }
    }

    for (const baseline of baselines) {
      const baseAbs = join(compatRootAbs, baseline);
      const label = `${COMPAT_ROOT}/${baseline}`;
      failures.push(...verifyBaselineManifest(baseAbs, label));

      let baselineCount = 0;
      for (const kind of ['ipc', 'server', 'wire']) {
        const subBaseAbs = join(baseAbs, kind);
        if (!existsSync(subBaseAbs)) continue;
        const curAbs = join(ROOT, 'contracts', kind);
        const baselineFiles = readdirSync(subBaseAbs)
          .filter((f) => f.endsWith('.schema.json'))
          .sort();
        for (const file of baselineFiles) {
          baselineCount += 1;
          totalSchemasChecked += 1;
          const curFile = join(curAbs, file);
          if (!existsSync(curFile)) {
            failures.push(`${label}/${kind}: baseline schema deleted from contracts/${kind}: ${file}`);
            continue;
          }
          const baseJson = JSON.parse(readFileSync(join(subBaseAbs, file), 'utf8'));
          const curJson = JSON.parse(readFileSync(curFile, 'utf8'));
          for (const direction of schemaDirections(kind, file)) {
            const errs = checkSchemaCompat(baseJson, curJson, {
              direction,
              schemaName: `${baseline}/${kind}/${file}`,
            });
            failures.push(...errs);
          }
        }
      }
      if (baselineCount === 0) {
        failures.push(`${label}: contains zero *.schema.json files`);
      }
      if (baseline === 'v0.117' && baselineCount < 27) {
        failures.push(`${label}: expected at least 27 frozen v0.117 IPC schemas, found ${baselineCount}`);
      }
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

  // 3. Frozen IPC_VERSION = 1, PROTOCOL_VERSION = 1, and MIN_REQUIRED_SHIM_EPOCH = 0 (H-011)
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

  const brandLibPath = join(ROOT, BRAND_LIB);
  if (!existsSync(brandLibPath)) {
    failures.push(`missing ${BRAND_LIB}`);
  } else {
    const src = stripRustComments(readFileSync(brandLibPath, 'utf8'));
    if (!/\bpub\s+const\s+MIN_REQUIRED_SHIM_EPOCH\s*:\s*u32\s*=\s*0\s*;/.test(src)) {
      failures.push(
        `${BRAND_LIB}: MIN_REQUIRED_SHIM_EPOCH must remain \`pub const MIN_REQUIRED_SHIM_EPOCH: u32 = 0;\` without explicit human approval (human gate H-011)`
      );
    }
  }

  // 4. Strict single-line 0.NNN apps/installer/version.txt (`astra-50`)
  const versionPath = join(ROOT, VERSION_FILE);
  if (!existsSync(versionPath)) {
    failures.push(`missing ${VERSION_FILE}`);
  } else {
    const raw = readFileSync(versionPath, 'utf8');
    if (!isValidReleaseVersion(raw)) {
      failures.push(`${VERSION_FILE}: invalid release version ${JSON.stringify(raw.trim())} (expected strict 0.NNN without leading v)`);
    }
  }

  if (failures.length > 0) {
    for (const f of failures) console.error(`FAIL [check-compat]: ${f}`);
    process.exit(1);
  }

  const ver = readFileSync(versionPath, 'utf8').trim();
  console.log(
    `check-compat OK (${totalSchemasChecked} baseline schemas verified across ${REQUIRED_BASELINES.join(', ')}, manifest.sha256 intact, zero deny_unknown_fields, IPC_VERSION=1, PROTOCOL_VERSION=1, MIN_REQUIRED_SHIM_EPOCH=0, version=${ver}).`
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
