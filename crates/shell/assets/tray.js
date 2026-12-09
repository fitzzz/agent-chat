// Live Omarchy Approvals Tray Popover client connected to the authenticated loopback bridge.
// Speaks only ViewSnapshot + ViewIntent / ActionToken (Law L5).

const TOKEN_KEY = 'agentchat.tray.token';

function takeToken() {
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const fromHash = hash.get('token');
  if (fromHash) {
    try {
      window.sessionStorage.setItem(TOKEN_KEY, fromHash);
    } catch {
      // Session storage unavailable.
    }
    window.history.replaceState(null, '', window.location.pathname);
    return fromHash;
  }
  try {
    return window.sessionStorage.getItem(TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

const authToken = takeToken();
let currentTray = null;
let openReplyHold = null;

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  return headers;
}

async function dispatchIntent(intent) {
  await fetch('/v1/dispatch', {
    method: 'POST',
    headers: authHeaders({ 'content-type': 'application/json' }),
    body: JSON.stringify({ intent }),
  });
}

function findChoice(card, predicate) {
  return (card.choices || []).find(predicate);
}

function renderWaiting(view) {
  const waitingEl = document.getElementById('tray-waiting');
  const countEl = document.getElementById('tray-count');
  const waiting = view.waiting || [];

  countEl.textContent =
    waiting.length > 0
      ? `${waiting.length} waiting`
      : view.paused
        ? 'Paused'
        : 'All clear';

  waitingEl.replaceChildren();
  if (waiting.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'tray-empty';
    empty.textContent = view.headline || 'Nothing needs you right now.';
    waitingEl.append(empty);
    return;
  }

  for (const card of waiting) {
    const article = document.createElement('article');
    article.className = 'req-card';

    const eyebrow = document.createElement('div');
    eyebrow.className = 'req-eyebrow';
    eyebrow.textContent = `${card.from_display} · ${card.session_title}`;

    const title = document.createElement('p');
    title.className = 'req-title';
    title.textContent = card.text;

    const actions = document.createElement('div');
    actions.className = 'req-actions';

    const allowChoice = findChoice(
      card,
      (c) => c.label !== 'Decline' && c.label !== 'Mute this sender',
    );
    if (allowChoice) {
      const allowBtn = document.createElement('button');
      allowBtn.type = 'button';
      allowBtn.className = 'tray-btn primary';
      allowBtn.textContent = 'Allow once';
      allowBtn.addEventListener('click', () => {
        void dispatchIntent({ intent: 'invoke_token', token: allowChoice.token });
      });
      actions.append(allowBtn);
    }

    if (card.intent === 'ask') {
      const replyBtn = document.createElement('button');
      replyBtn.type = 'button';
      replyBtn.className = 'tray-btn';
      replyBtn.textContent = 'Reply';
      replyBtn.addEventListener('click', () => {
        openReplyHold = openReplyHold === card.hold ? null : card.hold;
        if (currentTray) renderWaiting(currentTray);
      });
      actions.append(replyBtn);
    }

    const declineChoice = findChoice(card, (c) => c.label === 'Decline');
    if (declineChoice) {
      const declineBtn = document.createElement('button');
      declineBtn.type = 'button';
      declineBtn.className = 'tray-btn decline-right';
      declineBtn.textContent = 'Decline';
      declineBtn.addEventListener('click', () => {
        void dispatchIntent({ intent: 'invoke_token', token: declineChoice.token });
      });
      actions.append(declineBtn);
    }

    article.append(eyebrow, title, actions);

    if (openReplyHold === card.hold) {
      const replyBox = document.createElement('div');
      replyBox.className = 'reply-box';
      const input = document.createElement('textarea');
      input.className = 'reply-input';
      input.placeholder = 'Write a short answer for your teammate...';
      input.value = card.draft || '';

      const row = document.createElement('div');
      row.className = 'reply-actions';
      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'tray-btn';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', () => {
        openReplyHold = null;
        if (currentTray) renderWaiting(currentTray);
      });
      const sendBtn = document.createElement('button');
      sendBtn.type = 'button';
      sendBtn.className = 'tray-btn primary';
      sendBtn.textContent = 'Send reply';
      sendBtn.addEventListener('click', () => {
        const text = input.value.trim();
        if (!text) return;
        openReplyHold = null;
        void dispatchIntent({
          intent: 'decide',
          hold: card.hold,
          decision: 'send_edited_reply',
          edited_reply: text,
        });
      });
      row.append(cancelBtn, sendBtn);
      replyBox.append(input, row);
      article.append(replyBox);
    }

    waitingEl.append(article);
  }
}

function renderSettingRequests(view) {
  const el = document.getElementById('tray-settings-req');
  const items = view.setting_requests || [];
  el.replaceChildren();
  el.hidden = items.length === 0;
  for (const req of items) {
    const card = document.createElement('article');
    card.className = 'req-card';

    const eyebrow = document.createElement('div');
    eyebrow.className = 'req-eyebrow';
    eyebrow.textContent = 'Setting change';

    const title = document.createElement('p');
    title.className = 'req-title';
    title.textContent = req.summary;

    const actions = document.createElement('div');
    actions.className = 'req-actions';

    const acceptBtn = document.createElement('button');
    acceptBtn.type = 'button';
    acceptBtn.className = 'tray-btn primary';
    acceptBtn.textContent = 'Allow';
    acceptBtn.addEventListener('click', () => {
      void dispatchIntent({ intent: 'invoke_token', token: req.accept_token });
    });

    const declineBtn = document.createElement('button');
    declineBtn.type = 'button';
    declineBtn.className = 'tray-btn decline-right';
    declineBtn.textContent = 'Decline';
    declineBtn.addEventListener('click', () => {
      void dispatchIntent({ intent: 'invoke_token', token: req.decline_token });
    });

    actions.append(acceptBtn, declineBtn);
    card.append(eyebrow, title, actions);
    el.append(card);
  }
}

function renderTray(snapshot) {
  if (!snapshot || snapshot.screen !== 'tray') return;
  const view = snapshot.state;
  currentTray = view;
  renderWaiting(view);
  renderSettingRequests(view);

  const pauseBtn = document.getElementById('tray-pause-toggle');
  pauseBtn.setAttribute('aria-checked', String(Boolean(view.paused)));
}

function renderBlockedCount(snapshot) {
  if (!snapshot || snapshot.screen !== 'activity') return;
  const items = snapshot.state.items || [];
  const blocked = items.filter((i) => /block/i.test(i.summary || '')).length;
  const row = document.getElementById('tray-blocked-row');
  const label = document.getElementById('tray-blocked-label');
  if (blocked > 0) {
    label.textContent =
      blocked === 1
        ? '1 unsafe request blocked today'
        : `${blocked} unsafe requests blocked today`;
    row.hidden = false;
  } else {
    row.hidden = true;
  }
}

async function subscribeEvents() {
  try {
    const res = await fetch('/v1/events', { headers: authHeaders({ accept: 'text/event-stream' }) });
    if (!res.ok || !res.body) return;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx = buffer.indexOf('\n\n');
      while (idx !== -1) {
        const frame = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        for (const line of frame.split('\n')) {
          if (line.startsWith('data: ')) {
            try {
              const snap = JSON.parse(line.slice(6));
              if (snap.screen === 'tray') renderTray(snap);
              if (snap.screen === 'activity') renderBlockedCount(snap);
            } catch {
              // Ignore malformed frame.
            }
          }
        }
        idx = buffer.indexOf('\n\n');
      }
    }
  } catch {
    // Reconnect quietly when bridge restarts.
  }
}

async function init() {
  document.getElementById('tray-pause-toggle').addEventListener('click', () => {
    const next = !(currentTray && currentTray.paused);
    void dispatchIntent({ intent: 'set_paused', paused: next });
  });
  document.getElementById('tray-open-portal').addEventListener('click', () => {
    void dispatchIntent({ intent: 'open_web', path: '/' });
  });
  document.getElementById('tray-open-settings').addEventListener('click', () => {
    void dispatchIntent({ intent: 'open_web', path: '/settings' });
  });

  if (!authToken) {
    document.getElementById('tray-count').textContent = 'Locked';
    document.getElementById('tray-waiting').innerHTML =
      '<div class="tray-empty">Open this tray view from Agent Chat so the local session token is attached.</div>';
    return;
  }

  const [trayRes, activityRes] = await Promise.all([
    fetch('/v1/snapshot/tray', { headers: authHeaders() }).catch(() => null),
    fetch('/v1/snapshot/activity', { headers: authHeaders() }).catch(() => null),
  ]);
  if (trayRes && trayRes.ok) renderTray(await trayRes.json());
  if (activityRes && activityRes.ok) renderBlockedCount(await activityRes.json());
  void subscribeEvents();
}

void init();
