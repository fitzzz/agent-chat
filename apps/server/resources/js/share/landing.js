// @ts-check
// Zero-knowledge share landing page (`GET /s/{share}`).
//
// The `#v=1&k=<base64url 32 bytes>` fragment never leaves this browser: browsers do not send
// fragments to servers, this script never puts `k` in a URL query or a request body, and the
// page is served with `Referrer-Policy: no-referrer`. `k_desc` is derived with WebCrypto
// HKDF-SHA256 (salt = share id, info = "agentchat/v1/share/descriptor") exactly as
// `agentchat_crypto::derive_share_link_keys` does, and the descriptor is `nonce(12) || ct+tag`
// sealed with AES-256-GCM under AAD "agentchat/v1/share-descriptor/<share id>".
//
// Served verbatim from `/s-assets/landing.js` (first-party, CSP `script-src 'self'`), and
// type-checked by `npm run typecheck` against the generated `contracts.d.ts`.

/** @typedef {import('../types/contracts').ShareLandingPage} ShareLandingPage */
/** @typedef {import('../types/contracts').ShareDescriptor} ShareDescriptor */
/** @typedef {import('../types/contracts').AnsweringMode} AnsweringMode */
/** @typedef {import('../types/contracts').InstallCommand} InstallCommand */

export const DESCRIPTOR_INFO = 'agentchat/v1/share/descriptor';
export const DESCRIPTOR_AAD_PREFIX = 'agentchat/v1/share-descriptor/';
export const FRAGMENT_STORAGE_PREFIX = 'agentchat.share-fragment.';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Decodes strict canonical unpadded base64url (rejects invalid lengths and non-zero trailing bits).
 * @param {string} text
 * @returns {Uint8Array}
 */
export function b64urlDecode(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new Error('invalid base64url');
  }
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  if (b64urlEncode(out) !== text) throw new Error('non-canonical base64url');
  return out;
}

/**
 * Encodes unpadded base64url.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function b64urlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Parses `#v=1&k=...` using a strict canonical grammar matching Rust (no duplicates, no percent
 * decoding, no unknown parameters, canonical 32-byte unpadded base64url key).
 * @param {string} hash
 * @returns {Uint8Array | null}
 */
export function parseFragment(hash) {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!raw) return null;
  /** @type {string | null} */
  let version = null;
  /** @type {string | null} */
  let keyB64 = null;
  for (const part of raw.split('&')) {
    const eq = part.indexOf('=');
    if (eq <= 0) return null;
    const name = part.slice(0, eq);
    const value = part.slice(eq + 1);
    if (name === 'v') {
      if (version !== null) return null;
      version = value;
    } else if (name === 'k') {
      if (keyB64 !== null) return null;
      keyB64 = value;
    } else {
      return null;
    }
  }
  if (version !== '1' || keyB64 === null) return null;
  try {
    const k = b64urlDecode(keyB64);
    return k.length === 32 ? k : null;
  } catch {
    return null;
  }
}

/**
 * Derives the AES-256-GCM descriptor key `k_desc` from the fragment secret.
 * @param {SubtleCrypto} subtle
 * @param {Uint8Array} secret
 * @param {string} shareId
 * @returns {Promise<CryptoKey>}
 */
export async function deriveDescriptorKey(subtle, secret, shareId) {
  const base = await subtle.importKey('raw', /** @type {BufferSource} */ (secret), 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(shareId), info: encoder.encode(DESCRIPTOR_INFO) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}

/**
 * Opens a sealed `nonce(12) || ct+tag` share descriptor into its raw plaintext bytes.
 * @param {SubtleCrypto} subtle
 * @param {Uint8Array} secret
 * @param {string} shareId
 * @param {Uint8Array} sealed
 * @returns {Promise<Uint8Array>}
 */
export async function openDescriptorBytes(subtle, secret, shareId, sealed) {
  if (sealed.length < 12 + 16) throw new Error('sealed descriptor is too short');
  const key = await deriveDescriptorKey(subtle, secret, shareId);
  const plaintext = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: sealed.slice(0, 12),
      additionalData: encoder.encode(DESCRIPTOR_AAD_PREFIX + shareId),
      tagLength: 128,
    },
    key,
    sealed.slice(12),
  );
  return new Uint8Array(plaintext);
}

/**
 * Opens a sealed share descriptor and parses its `ShareDescriptor` JSON.
 * @param {SubtleCrypto} subtle
 * @param {Uint8Array} secret
 * @param {string} shareId
 * @param {Uint8Array} sealed
 * @returns {Promise<ShareDescriptor>}
 */
export async function openDescriptor(subtle, secret, shareId, sealed) {
  return JSON.parse(decoder.decode(await openDescriptorBytes(subtle, secret, shareId, sealed)));
}

/**
 * The `agentchat://open?...#v=1&k=...` handoff URL for an installed app.
 * @param {string} scheme
 * @param {string} server
 * @param {string} shareId
 * @param {Uint8Array} secret
 * @returns {string}
 */
export function handoffUrl(scheme, server, shareId, secret) {
  const query = new URLSearchParams({ server, share: shareId });
  return `${scheme}://open?${query.toString()}#v=1&k=${b64urlEncode(secret)}`;
}

/**
 * The full share link, rebuilt locally (only ever placed on the clipboard by user action).
 * @param {string} server
 * @param {string} shareId
 * @param {Uint8Array} secret
 * @returns {string}
 */
export function shareLink(server, shareId, secret) {
  return `${server}/s/${shareId}#v=1&k=${b64urlEncode(secret)}`;
}

/**
 * Fixed local instruction placed on the clipboard for the recipient's agent.
 * Deliberately excludes untrusted remote free text (such as sender display names or session
 * labels) so remote accounts cannot inject instructions into a user-authority prompt.
 * @param {string} product
 * @param {string} scheme
 * @param {string} server
 * @param {string} shareId
 * @param {Uint8Array} secret
 * @returns {string}
 */
export function agentPrompt(product, scheme, server, shareId, secret) {
  return `Join this shared ${product} session using the ${scheme} tools: ${shareLink(server, shareId, secret)}`;
}

/**
 * Builds the unlocked landing headline and calm sub-note from the decrypted descriptor.
 * When `descriptor.group === true`, renders the group-chat invite copy locally in the browser
 * while the server remains 100% blind to descriptor contents (ICR GROUP-CHAT-001).
 * @param {string} ownerDisplay
 * @param {ShareDescriptor & { group?: boolean }} descriptor
 * @returns {{ headline: string, subtitle: string }}
 */
export function formatInviteHeader(ownerDisplay, descriptor) {
  if (descriptor.group === true) {
    return {
      headline: `${ownerDisplay} invited you to a group chat: ${descriptor.session_label}`,
      subtitle: 'Others who open this link join the same chat.',
    };
  }
  return {
    headline: descriptor.session_label,
    subtitle: `${ownerDisplay} shared this session with you.`,
  };
}

/**
 * A plain-language label for an answering mode.
 * @param {AnsweringMode} mode
 * @returns {string}
 */
export function describeMode(mode) {
  switch (mode) {
    case 'ask_me_first':
      return 'Asks the owner before every answer';
    case 'shared_context_only':
      return 'Answers from shared context only';
    case 'read_only_side_helper':
      return 'Answers with a read-only side helper';
    case 'live_read_only':
      return 'Auto-reply (harness permissions)';
    default:
      return 'Unknown';
  }
}

/**
 * Picks the install command for this browser's OS first.
 * @param {InstallCommand[]} commands
 * @param {string} userAgent
 * @returns {InstallCommand[]}
 */
export function orderInstallCommands(commands, userAgent) {
  const ua = userAgent.toLowerCase();
  const os = ua.includes('windows') ? 'windows' : ua.includes('mac os') || ua.includes('macintosh') ? 'macos' : 'linux';
  return [...commands].sort((a, b) => Number(b.os === os) - Number(a.os === os));
}

/**
 * Direct button labels for the 3-OS download row in "Need the app".
 * @param {string} os
 * @returns {string}
 */
export function downloadButtonLabel(os) {
  switch (os) {
    case 'linux':
      return 'Download for Linux / Omarchy';
    case 'windows':
      return 'Download for Windows';
    case 'macos':
      return 'Download for Mac';
    default:
      return `Download for ${os}`;
  }
}

/**
 * Reads the fragment secret from the address bar (always stripping any non-empty fragment from
 * history) or recovers it from `sessionStorage` ONLY when the address bar fragment is absent.
 * A malformed fragment fails closed instead of silently falling back to a cached secret.
 * @param {string} shareId
 * @returns {Uint8Array | null}
 */
function takeSecret(shareId) {
  const storageKey = FRAGMENT_STORAGE_PREFIX + shareId;
  const rawHash = window.location.hash;
  const hasFragment = rawHash.length > 0 && rawHash !== '#';
  if (hasFragment) {
    // Strip the fragment (valid or invalid) from history immediately so secrets never linger.
    window.history.replaceState(null, '', window.location.pathname);
    const fromHash = parseFragment(rawHash);
    if (!fromHash) return null;
    try {
      window.sessionStorage.setItem(storageKey, b64urlEncode(fromHash));
    } catch {
      // Storage may be disabled; the secret still works for this page view.
    }
    return fromHash;
  }
  try {
    const stored = window.sessionStorage.getItem(storageKey);
    if (!stored) return null;
    const decoded = b64urlDecode(stored);
    return decoded.length === 32 ? decoded : null;
  } catch {
    return null;
  }
}

/**
 * Copies `text` to the clipboard when available and updates `button.textContent`.
 * When `navigator.clipboard.writeText` is absent or rejects, catches the failure cleanly and
 * invokes `onFallback(text)` so a local selectable text fallback can be shown with zero
 * unhandled rejections and zero server traffic.
 *
 * @param {string} text
 * @param {{ textContent: string | null }} button
 * @param {string} copiedLabel
 * @param {{
 *   clipboard?: { writeText?: (value: string) => Promise<void> } | null,
 *   onFallback?: (value: string) => void,
 *   fallbackLabel?: string,
 * }} [options]
 * @returns {Promise<boolean>}
 */
export async function copyWithFallback(text, button, copiedLabel, options = {}) {
  const clipboard =
    'clipboard' in options
      ? options.clipboard
      : typeof navigator !== 'undefined'
        ? navigator.clipboard
        : null;
  if (clipboard && typeof clipboard.writeText === 'function') {
    try {
      await clipboard.writeText(text);
      button.textContent = copiedLabel;
      return true;
    } catch {
      // Fall through to local selectable text fallback.
    }
  }
  button.textContent = options.fallbackLabel ?? 'Select text below to copy';
  if (typeof options.onFallback === 'function') {
    options.onFallback(text);
  }
  return false;
}

/**
 * Reveals or updates a local selectable readonly fallback box inside `container`.
 * @param {HTMLElement} container
 * @param {string} fallbackId
 * @param {string} text
 */
function showCopyFallback(container, fallbackId, text) {
  let box = document.getElementById(fallbackId);
  /** @type {HTMLTextAreaElement | null} */
  let field = null;
  if (!box) {
    box = document.createElement('div');
    box.id = fallbackId;
    box.className = 'command-box copy-fallback';
    const label = document.createElement('span');
    label.className = 'meta-label';
    label.textContent = 'Clipboard unavailable. Select and copy this text locally:';
    field = document.createElement('textarea');
    field.className = 'command-text copy-fallback-field';
    field.readOnly = true;
    field.rows = 3;
    field.setAttribute('aria-label', 'Selectable copy fallback');
    box.append(label, field);
    container.append(box);
  } else {
    field = box.querySelector('textarea');
  }
  box.hidden = false;
  if (field) {
    field.value = text;
    field.focus();
    field.select();
  }
}

/** @param {string} id */
function byId(id) {
  const element = document.getElementById(id);
  if (!element) throw new Error(`missing #${id}`);
  return element;
}

/** @param {string} message */
function showError(message) {
  const error = byId('error');
  error.textContent = message;
  error.hidden = false;
  byId('status').hidden = true;
}

async function main() {
  const root = byId('landing');
  /** @type {ShareLandingPage} */
  const props = JSON.parse(byId('share-props').textContent ?? '{}');
  const scheme = root.dataset.scheme ?? 'agentchat';
  const secret = takeSecret(props.share_id);
  if (!secret) {
    showError('This link is missing its secret part (everything after #). Ask for the full link again.');
    return;
  }

  /** @type {ShareDescriptor} */
  let descriptor;
  try {
    const response = await fetch(`/api/v1/s/${encodeURIComponent(props.share_id)}/descriptor`, {
      headers: { accept: 'application/json' },
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
    });
    if (!response.ok) throw new Error(`descriptor ${response.status}`);
    const body = await response.json();
    descriptor = await openDescriptor(window.crypto.subtle, secret, props.share_id, b64urlDecode(body.sealed_descriptor));
  } catch {
    showError('This link could not be unlocked. It may be incomplete, expired, or revoked.');
    return;
  }

  byId('status').hidden = true;
  const { headline, subtitle } = formatInviteHeader(props.owner_display, descriptor);
  byId('session-label').textContent = headline;
  byId('title').textContent = subtitle;
  byId('harness').textContent = descriptor.harness;
  byId('answering').textContent = describeMode(descriptor.answering_hint);
  byId('details').hidden = false;
  byId('invite-body').hidden = false;

  const tabInstalled = byId('tab-installed');
  const tabNeedApp = byId('tab-need-app');
  const panelInstalled = byId('installed');
  const panelNeedApp = byId('not-installed');

  /** @param {'installed' | 'need'} mode */
  const setTab = (mode) => {
    const installed = mode === 'installed';
    tabInstalled.classList.toggle('active', installed);
    tabInstalled.setAttribute('aria-selected', String(installed));
    tabNeedApp.classList.toggle('active', !installed);
    tabNeedApp.setAttribute('aria-selected', String(!installed));
    panelInstalled.hidden = !installed;
    panelNeedApp.hidden = installed;
  };
  tabInstalled.addEventListener('click', () => setTab('installed'));
  tabNeedApp.addEventListener('click', () => setTab('need'));
  setTab('installed');

  const open = /** @type {HTMLAnchorElement} */ (byId('open'));
  open.href = handoffUrl(scheme, props.server_url, props.share_id, secret);
  // Keep the tab-scoped sessionStorage secret so the user can retry if the OS handler prompt is
  // canceled; sessionStorage never leaves this browser tab.
  const copyPromptBtn = byId('copy-prompt');
  copyPromptBtn.addEventListener('click', () => {
    const prompt = agentPrompt(
      root.dataset.product ?? 'agent-chat',
      scheme,
      props.server_url,
      props.share_id,
      secret,
    );
    void copyWithFallback(prompt, copyPromptBtn, 'Copied for your agent', {
      onFallback: (value) => showCopyFallback(panelInstalled, 'copy-prompt-fallback', value),
    });
  });

  // Step 1: Three direct OS download buttons (no OS dropdown).
  const ordered = orderInstallCommands(props.install_commands, navigator.userAgent);
  const buttonsWrap = byId('download-buttons');
  const cmdWrap = byId('selected-command-wrap');
  const cmdLabel = byId('selected-command-label');
  const cmdText = byId('selected-command');
  const copyCmdBtn = byId('copy-command');
  let activeCommand = '';

  /** @param {InstallCommand} command */
  const selectCommand = (command) => {
    activeCommand = command.command;
    cmdLabel.textContent = `${command.label} installer command`;
    cmdText.textContent = command.command;
    cmdWrap.hidden = false;
    copyCmdBtn.textContent = 'Copy command';
  };

  for (const [index, command] of ordered.entries()) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = index === 0 ? 'button' : 'button secondary';
    btn.textContent = downloadButtonLabel(command.os);
    btn.addEventListener('click', () => {
      selectCommand(command);
      void copyWithFallback(command.command, copyCmdBtn, 'Copied', {
        fallbackLabel: 'Copy command',
      });
    });
    buttonsWrap.append(btn);
  }
  copyCmdBtn.addEventListener('click', () => {
    if (!activeCommand) return;
    void copyWithFallback(activeCommand, copyCmdBtn, 'Copied', {
      onFallback: (value) => showCopyFallback(cmdWrap, 'copy-command-fallback', value),
    });
  });

  // Step 2: Read-only copyable company server URL.
  byId('server-url-value').textContent = props.server_url;
  const copyServerBtn = byId('copy-server');
  copyServerBtn.addEventListener('click', () => {
    void copyWithFallback(props.server_url, copyServerBtn, 'Copied', {
      onFallback: (value) => {
        const step = copyServerBtn.closest('.step-block') ?? panelNeedApp;
        showCopyFallback(/** @type {HTMLElement} */ (step), 'copy-server-fallback', value);
      },
    });
  });

  root.dataset.state = 'ready';
}

if (typeof document !== 'undefined' && document.getElementById('landing')) {
  main().catch(() => showError('Something went wrong while opening this link.'));
}
