// WebCrypto conformance for the share landing page: the browser-side HKDF-SHA256 +
// AES-256-GCM in `landing.js` must open exactly what `agentchat_crypto::seal_share_descriptor`
// sealed. The vectors are pinned by `tests/landing.rs` (vector 1 is the WP-1 crypto unit vector).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import {
  agentPrompt,
  b64urlDecode,
  b64urlEncode,
  copyWithFallback,
  describeMode,
  downloadButtonLabel,
  formatInviteHeader,
  handoffUrl,
  openDescriptor,
  openDescriptorBytes,
  orderInstallCommands,
  parseFragment,
  shareLink,
  DESCRIPTOR_AAD_PREFIX,
  DESCRIPTOR_INFO,
} from './landing.js';

const vectors = JSON.parse(readFileSync(new URL('../../../tests/fixtures/share_descriptor_vectors.json', import.meta.url), 'utf8'));
const { subtle } = globalThis.crypto;
const hex = (bytes) => Buffer.from(bytes).toString('hex');

test('there are vectors to check', () => {
  assert.ok(vectors.length >= 2);
});

for (const vector of vectors) {
  test(`${vector.name}: the fragment parses to the 32-byte secret`, () => {
    const secret = parseFragment(vector.fragment);
    assert.ok(secret);
    assert.equal(b64urlEncode(secret), vector.secret_b64url);
  });

  test(`${vector.name}: WebCrypto HKDF-SHA256 derives k_desc`, async () => {
    const secret = b64urlDecode(vector.secret_b64url);
    const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode(vector.share_id), info: new TextEncoder().encode(DESCRIPTOR_INFO) },
      base,
      256,
    );
    assert.equal(hex(new Uint8Array(bits)), vector.k_desc_hex);
  });

  test(`${vector.name}: WebCrypto AES-256-GCM opens the Rust-sealed descriptor`, async () => {
    const secret = b64urlDecode(vector.secret_b64url);
    const sealed = b64urlDecode(vector.sealed_b64url);
    const plaintext = await openDescriptorBytes(subtle, secret, vector.share_id, sealed);
    assert.equal(new TextDecoder().decode(plaintext), vector.plaintext_utf8);
  });

  test(`${vector.name}: tampering, a wrong share id, or a wrong secret fail closed`, async () => {
    const secret = b64urlDecode(vector.secret_b64url);
    const sealed = b64urlDecode(vector.sealed_b64url);
    const flipped = sealed.slice();
    flipped[flipped.length - 1] ^= 1;
    await assert.rejects(openDescriptorBytes(subtle, secret, vector.share_id, flipped));
    await assert.rejects(openDescriptorBytes(subtle, secret, 'sh_01J00000000000000000000000', sealed));
    const wrong = secret.slice();
    wrong[0] ^= 1;
    await assert.rejects(openDescriptorBytes(subtle, wrong, vector.share_id, sealed));
    await assert.rejects(openDescriptorBytes(subtle, secret, vector.share_id, sealed.slice(0, 20)));
  });
}

test('the JSON vector decodes to a ShareDescriptor', async () => {
  const vector = vectors.find((v) => v.name === 'share-descriptor-json');
  const descriptor = await openDescriptor(subtle, b64urlDecode(vector.secret_b64url), vector.share_id, b64urlDecode(vector.sealed_b64url));
  assert.equal(descriptor.session_label, 'billing-api refactor');
  assert.equal(describeMode(descriptor.answering_hint), 'Answers from shared context only');
  assert.equal(describeMode('live_read_only'), 'Auto-reply (harness permissions)');
  assert.equal(describeMode('ask_me_first'), 'Asks the owner before every answer');
});

test('fragments must be version 1 with a 32-byte canonical key and no duplicates', () => {
  const validKey = 'QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI';
  assert.ok(parseFragment(`#v=1&k=${validKey}`));
  assert.equal(parseFragment(`#v=2&k=${validKey}`), null);
  assert.equal(parseFragment(`#v=1&k=${validKey}&v=2`), null);
  assert.equal(parseFragment(`#v=1&k=${validKey}&k=${validKey}`), null);
  assert.equal(parseFragment(`#v=1&k=${validKey}&extra=1`), null);
  assert.equal(parseFragment(`#v=%31&k=${validKey}`), null);
  // Non-canonical trailing padding bits on the 43rd base64url character (0x42 => 'I', flipping bit 0 => 'J').
  assert.equal(parseFragment('#v=1&k=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJ'), null);
  assert.equal(parseFragment('#v=1&k=QkJC'), null);
  assert.equal(parseFragment('#v=1&k=!!'), null);
  assert.equal(parseFragment(''), null);
});

test('agent prompt contains only fixed local instruction and canonical link (no sender prose)', () => {
  const secret = new Uint8Array(32).fill(0x42);
  const prompt = agentPrompt(
    'Agent Chat',
    'agentchat',
    'https://chat.example.com',
    'sh_01HF7YAT00144GJ289144GJ289',
    secret,
  );
  assert.equal(
    prompt,
    'Join this shared Agent Chat session using the agentchat tools: https://chat.example.com/s/sh_01HF7YAT00144GJ289144GJ289#v=1&k=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI',
  );
});

test('the handoff keeps the secret in the fragment, never the query', () => {
  const secret = new Uint8Array(32).fill(0x42);
  const url = handoffUrl('agentchat', 'https://chat.example.com', 'sh_01HF7YAT00144GJ289144GJ289', secret);
  const [beforeHash, fragment] = url.split('#');
  assert.equal(beforeHash, 'agentchat://open?server=https%3A%2F%2Fchat.example.com&share=sh_01HF7YAT00144GJ289144GJ289');
  assert.equal(fragment, 'v=1&k=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI');
  assert.equal(
    shareLink('https://chat.example.com', 'sh_01HF7YAT00144GJ289144GJ289', secret),
    'https://chat.example.com/s/sh_01HF7YAT00144GJ289144GJ289#v=1&k=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI',
  );
});

test('install commands are ordered for the visitor OS', () => {
  const commands = [
    { os: 'linux', label: 'Linux', command: 'a' },
    { os: 'macos', label: 'macOS', command: 'b' },
    { os: 'windows', label: 'Windows', command: 'c' },
  ];
  assert.equal(orderInstallCommands(commands, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)')[0].os, 'windows');
  assert.equal(orderInstallCommands(commands, 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)')[0].os, 'macos');
  assert.equal(orderInstallCommands(commands, 'Mozilla/5.0 (X11; Linux x86_64)')[0].os, 'linux');
  assert.equal(downloadButtonLabel('linux'), 'Download for Linux / Omarchy');
  assert.equal(downloadButtonLabel('windows'), 'Download for Windows');
  assert.equal(downloadButtonLabel('macos'), 'Download for Mac');
});

test('group-chat descriptor renders group headline and calm note locally (server blind)', async () => {
  const secret = new Uint8Array(32).fill(0x33);
  const shareId = 'sh_01HF7YAT00144GJ289144GJ299';
  const payload = {
    session_label: 'Business Automation Plan',
    owner_display: 'Fitz',
    harness: 'claude-code',
    answering_hint: 'live_read_only',
    created_at: 1800000000000,
    group: true,
  };
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  const encKey = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode(shareId),
      info: new TextEncoder().encode(DESCRIPTOR_INFO),
    },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const iv = new Uint8Array(12).fill(0x5a);
  const ct = new Uint8Array(
    await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: new TextEncoder().encode(DESCRIPTOR_AAD_PREFIX + shareId),
        tagLength: 128,
      },
      encKey,
      new TextEncoder().encode(JSON.stringify(payload)),
    ),
  );
  const sealed = new Uint8Array(iv.length + ct.length);
  sealed.set(iv, 0);
  sealed.set(ct, iv.length);

  const decrypted = await openDescriptor(subtle, secret, shareId, sealed);
  assert.deepEqual(formatInviteHeader('Fitz', decrypted), {
    headline: 'Fitz invited you to a group chat: Business Automation Plan',
    subtitle: 'Others who open this link join the same chat.',
  });

  // Non-group descriptors (false or omitted) preserve the existing 1:1 invite copy verbatim.
  assert.deepEqual(
    formatInviteHeader('Fitz', { ...payload, group: false }),
    {
      headline: 'Business Automation Plan',
      subtitle: 'Fitz shared this session with you.',
    },
  );
  const { group: _omitted, ...legacyPayload } = payload;
  assert.deepEqual(formatInviteHeader('Fitz', legacyPayload), {
    headline: 'Business Automation Plan',
    subtitle: 'Fitz shared this session with you.',
  });
});

test('copyWithFallback copies via clipboard and degrades cleanly on absent or rejecting clipboard', async () => {
  const button = { textContent: 'Copy message for your agent' };
  let written = '';
  let fallbackText = '';
  const ok = await copyWithFallback('secret prompt', button, 'Copied for your agent', {
    clipboard: {
      writeText: async (text) => {
        written = text;
      },
    },
    onFallback: (text) => {
      fallbackText = text;
    },
  });
  assert.equal(ok, true);
  assert.equal(written, 'secret prompt');
  assert.equal(button.textContent, 'Copied for your agent');
  assert.equal(fallbackText, '');

  // Rejecting clipboard permission must not throw and must trigger local fallback.
  const buttonReject = { textContent: 'Copy message for your agent' };
  const okReject = await copyWithFallback('secret prompt 2', buttonReject, 'Copied for your agent', {
    clipboard: {
      writeText: async () => {
        throw new Error('NotAllowedError');
      },
    },
    onFallback: (text) => {
      fallbackText = text;
    },
  });
  assert.equal(okReject, false);
  assert.equal(fallbackText, 'secret prompt 2');
  assert.equal(buttonReject.textContent, 'Select text below to copy');

  // Absent clipboard (non-secure HTTP context) must also degrade cleanly.
  fallbackText = '';
  const buttonAbsent = { textContent: 'Copy server' };
  const okAbsent = await copyWithFallback('https://chat.example.com', buttonAbsent, 'Copied', {
    clipboard: null,
    onFallback: (text) => {
      fallbackText = text;
    },
  });
  assert.equal(okAbsent, false);
  assert.equal(fallbackText, 'https://chat.example.com');
  assert.equal(buttonAbsent.textContent, 'Select text below to copy');
});
