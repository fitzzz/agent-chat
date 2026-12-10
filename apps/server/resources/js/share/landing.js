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
 * Decodes unpadded base64url.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function b64urlDecode(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('invalid base64url');
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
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
 * Parses `#v=1&k=...`, returning the 32-byte secret or `null`.
 * @param {string} hash
 * @returns {Uint8Array | null}
 */
export function parseFragment(hash) {
  const params = new URLSearchParams(hash.startsWith('#') ? hash.slice(1) : hash);
  if (params.get('v') !== '1') return null;
  try {
    const k = b64urlDecode(params.get('k') ?? '');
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
      return 'My open agent (harness permissions)';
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
 * Reads the fragment secret from the address bar (then strips it from history) or from
 * `sessionStorage` (kept across a sign-in or install detour, cleared on handoff).
 * @param {string} shareId
 * @returns {Uint8Array | null}
 */
function takeSecret(shareId) {
  const storageKey = FRAGMENT_STORAGE_PREFIX + shareId;
  const fromHash = parseFragment(window.location.hash);
  if (fromHash) {
    try {
      window.sessionStorage.setItem(storageKey, b64urlEncode(fromHash));
    } catch {
      // Storage may be disabled; the secret still works for this page view.
    }
    window.history.replaceState(null, '', window.location.pathname);
    return fromHash;
  }
  try {
    const stored = window.sessionStorage.getItem(storageKey);
    return stored ? b64urlDecode(stored) : null;
  } catch {
    return null;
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
  byId('session-label').textContent = descriptor.session_label;
  byId('title').textContent = `${props.owner_display} shared this session with you.`;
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
  open.addEventListener('click', () => {
    try {
      window.sessionStorage.removeItem(FRAGMENT_STORAGE_PREFIX + props.share_id);
    } catch {
      // Nothing stored.
    }
  });
  byId('copy-prompt').addEventListener('click', async () => {
    const prompt = `Join the shared ${root.dataset.product ?? 'agent-chat'} session from ${props.owner_display} using the ${scheme} tools: ${shareLink(props.server_url, props.share_id, secret)}`;
    await navigator.clipboard.writeText(prompt);
    byId('copy-prompt').textContent = 'Copied for your agent';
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
    btn.addEventListener('click', async () => {
      selectCommand(command);
      try {
        await navigator.clipboard.writeText(command.command);
        copyCmdBtn.textContent = 'Copied';
      } catch {
        // User can click Copy command manually.
      }
    });
    buttonsWrap.append(btn);
  }
  copyCmdBtn.addEventListener('click', async () => {
    if (!activeCommand) return;
    await navigator.clipboard.writeText(activeCommand);
    copyCmdBtn.textContent = 'Copied';
  });

  // Step 2: Read-only copyable company server URL.
  byId('server-url-value').textContent = props.server_url;
  const copyServerBtn = byId('copy-server');
  copyServerBtn.addEventListener('click', async () => {
    await navigator.clipboard.writeText(props.server_url);
    copyServerBtn.textContent = 'Copied';
  });

  root.dataset.state = 'ready';
}

if (typeof document !== 'undefined' && document.getElementById('landing')) {
  main().catch(() => showError('Something went wrong while opening this link.'));
}
