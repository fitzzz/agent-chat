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
const replyDrafts = new Map();
let countdownTimer = null;

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  return headers;
}

async function dispatchIntent(intent) {
  try {
    const res = await fetch('/v1/dispatch', {
      method: 'POST',
      headers: authHeaders({ 'content-type': 'application/json' }),
      body: JSON.stringify({ intent }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function updateCountdowns() {
  const bars = document.querySelectorAll('.req-countdown[data-deadline-ms]');
  let active = 0;
  const now = Date.now();
  for (const bar of bars) {
    const deadline = Number(bar.dataset.deadlineMs || 0);
    const left = Math.max(0, deadline - now);
    if (left <= 0) {
      bar.hidden = true;
    } else {
      bar.hidden = false;
      const fill = bar.firstElementChild;
      if (fill) {
        fill.style.width = `${Math.min(100, (left / 25000) * 100)}%`;
      }
      active += 1;
    }
  }
  if (active === 0 && countdownTimer !== null) {
    window.clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function ensureCountdownTimer() {
  if (countdownTimer === null) {
    countdownTimer = window.setInterval(updateCountdowns, 250);
  }
}

function findChoice(card, predicate) {
  return (card.choices || []).find(predicate);
}

function isSevereCard(card) {
  return !card.from_verified || (card.risk_chips || []).some((c) => Boolean(c.severe));
}

function whyHeldText(why) {
  switch (why) {
    case 'intent_requires_owner':
      return 'Action requests always need your approval.';
    case 'sensitive_content':
      return 'Flagged as potentially sensitive or unsafe.';
    case 'needs_private_context':
      return 'Shared files did not have enough context.';
    case 'loop_breaker':
      return 'Paused after repeated automatic turns on this thread.';
    case 'draft_needs_review':
      return 'Draft needs your review before sending.';
    case 'ask_me_first_mode':
      return 'Session is set to ask you first.';
    case 'paused':
      return 'Automatic answers are paused.';
    case 'budget_exceeded':
      return 'Daily automatic answer limit reached.';
    default:
      return '';
  }
}

const QUESTION_OPTIONS = [
  ['live_read_only', 'Auto-reply'],
  ['read_only_side_helper', 'Read-only helper'],
  ['shared_context_only', 'Shared files only'],
  ['ask_me_first', 'Ask me first'],
];

const ACTION_OPTIONS = [
  ['', 'Use account default'],
  ['ask_before_actions', 'Ask me first'],
  ['allow_own_computers', 'My other computers'],
  ['allow_everyone_here', 'Everyone connected here'],
];

function possessive(name) {
  return /s$/i.test(name) ? `${name}'` : `${name}'s`;
}

function actionTitle(card) {
  const action = card.action_request;
  const verb = String(action.verb || '').trim() || 'take an action';
  const device = card.peer_device ? ` on ${card.peer_device}` : '';
  return `${possessive(card.from_display)} agent${device} wants to ${verb}`;
}

function isLiveSessionChoice(choice) {
  const label = String(choice.label || '').toLowerCase();
  return label.includes('my session');
}

function renderWaiting(view) {
  const waitingEl = document.getElementById('tray-waiting');
  const countEl = document.getElementById('tray-count');
  const waiting = view.waiting || [];

  // Preserve in-progress reply text, focus, and cursor selection across snapshot re-renders.
  let savedSelection = null;
  const activeEl = document.activeElement;
  if (
    openReplyHold &&
    activeEl &&
    activeEl.classList &&
    activeEl.classList.contains('reply-input')
  ) {
    replyDrafts.set(openReplyHold, activeEl.value);
    savedSelection = {
      hold: openReplyHold,
      start: activeEl.selectionStart,
      end: activeEl.selectionEnd,
    };
  }
  const liveHolds = new Set(waiting.map((c) => c.hold));
  for (const hold of Array.from(replyDrafts.keys())) {
    if (!liveHolds.has(hold)) {
      replyDrafts.delete(hold);
    }
  }
  if (openReplyHold && !liveHolds.has(openReplyHold)) {
    openReplyHold = null;
  }

  countEl.textContent =
    view.tone === 'offline'
      ? 'Offline'
      : waiting.length > 0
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
    updateCountdowns();
    return;
  }

  let hasLiveCountdown = false;
  for (const card of waiting) {
    const article = document.createElement('article');
    article.className = 'req-card';

    const eyebrow = document.createElement('div');
    eyebrow.className = 'req-eyebrow';
    const sender = card.peer_device
      ? `${card.from_display} · ${card.peer_device}`
      : card.from_display;
    eyebrow.textContent = `${sender} · ${card.session_title}`;

    const title = document.createElement('p');
    title.className = 'req-title';
    title.textContent = card.action_request ? actionTitle(card) : card.text;

    article.append(eyebrow, title);

    if (card.action_request) {
      const action = card.action_request;
      const target = action.target || action.command_preview;
      if (target) {
        const preview = document.createElement('p');
        preview.className = 'req-preview';
        preview.textContent = target;
        article.append(preview);
      }
      if (action.summary) {
        const summary = document.createElement('p');
        summary.className = 'req-why';
        summary.textContent = action.summary;
        article.append(summary);
      }
      if (action.wait_deadline_ms) {
        const deadlineMs = Number(action.wait_deadline_ms);
        const left = Math.max(0, deadlineMs - Date.now());
        if (left > 0) {
          const bar = document.createElement('div');
          bar.className = 'req-countdown';
          bar.dataset.deadlineMs = String(deadlineMs);
          const fill = document.createElement('span');
          fill.style.width = `${Math.min(100, (left / 25000) * 100)}%`;
          bar.append(fill);
          article.append(bar);
          hasLiveCountdown = true;
        }
      }
    }

    const reason = whyHeldText(card.why_held);
    if (reason) {
      const whyEl = document.createElement('p');
      whyEl.className = 'req-why';
      whyEl.textContent = reason;
      article.append(whyEl);
    }

    const chips = [];
    if (!card.from_verified) {
      chips.push({ label: 'Unverified device', severe: true });
    }
    for (const chip of card.risk_chips || []) {
      chips.push(chip);
    }
    if (chips.length > 0) {
      const chipsEl = document.createElement('div');
      chipsEl.className = 'req-chips';
      for (const chip of chips) {
        const badge = document.createElement('span');
        badge.className = chip.severe ? 'req-chip severe' : 'req-chip';
        badge.textContent = chip.label;
        chipsEl.append(badge);
      }
      article.append(chipsEl);
    }

    const actions = document.createElement('div');
    actions.className = 'req-actions';

    const severe = isSevereCard(card);
    const actionChoices = card.action_request
      ? (card.choices || []).filter(
          (c) =>
            c.style !== 'danger' &&
            c.label !== 'Reply' &&
            c.label !== 'Decline' &&
            c.label !== 'Mute this sender',
        )
      : [];
    for (const choice of actionChoices) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = choice.style === 'primary' ? 'tray-btn primary' : 'tray-btn';
      btn.textContent = choice.label;
      btn.addEventListener('click', () => {
        void dispatchIntent({ intent: 'invoke_token', token: choice.token });
      });
      actions.append(btn);
    }
    const safeQuickChoice =
      actionChoices.length === 0 && !severe && card.intent === 'ask'
        ? findChoice(
            card,
            (c) =>
              c.label !== 'Decline' &&
              c.label !== 'Mute this sender' &&
              !isLiveSessionChoice(c),
          )
        : null;

    if (safeQuickChoice) {
      const allowBtn = document.createElement('button');
      allowBtn.type = 'button';
      allowBtn.className =
        safeQuickChoice.style === 'primary' ? 'tray-btn primary' : 'tray-btn';
      allowBtn.textContent = safeQuickChoice.label;
      allowBtn.addEventListener('click', () => {
        void dispatchIntent({ intent: 'invoke_token', token: safeQuickChoice.token });
      });
      actions.append(allowBtn);
    } else if (actionChoices.length === 0) {
      const reviewBtn = document.createElement('button');
      reviewBtn.type = 'button';
      reviewBtn.className = 'tray-btn';
      reviewBtn.textContent = 'Review…';
      reviewBtn.addEventListener('click', () => {
        void dispatchIntent({ intent: 'open', screen: 'approvals' });
      });
      actions.append(reviewBtn);
    }

    if (card.intent === 'ask' && !card.action_request) {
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

    article.append(actions);

    if (openReplyHold === card.hold && !card.action_request) {
      const replyBox = document.createElement('div');
      replyBox.className = 'reply-box';
      const input = document.createElement('textarea');
      input.className = 'reply-input';
      input.placeholder = 'Write a short answer for your teammate...';
      input.value = replyDrafts.has(card.hold) ? replyDrafts.get(card.hold) : card.draft || '';
      input.addEventListener('input', () => {
        replyDrafts.set(card.hold, input.value);
      });

      const row = document.createElement('div');
      row.className = 'reply-actions';
      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'tray-btn';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', () => {
        replyDrafts.delete(card.hold);
        openReplyHold = null;
        if (currentTray) renderWaiting(currentTray);
      });
      const sendBtn = document.createElement('button');
      sendBtn.type = 'button';
      sendBtn.className = 'tray-btn primary';
      sendBtn.textContent = 'Send reply';
      sendBtn.addEventListener('click', async () => {
        const text = input.value.trim();
        if (!text) return;
        sendBtn.disabled = true;
        const ok = await dispatchIntent({
          intent: 'decide',
          hold: card.hold,
          decision: 'send_edited_reply',
          edited_reply: text,
        });
        if (ok) {
          replyDrafts.delete(card.hold);
          openReplyHold = null;
          if (currentTray) renderWaiting(currentTray);
        } else {
          sendBtn.disabled = false;
        }
      });
      row.append(cancelBtn, sendBtn);
      replyBox.append(input, row);
      article.append(replyBox);

      if (savedSelection && savedSelection.hold === card.hold) {
        window.queueMicrotask(() => {
          input.focus();
          if (
            typeof savedSelection.start === 'number' &&
            typeof savedSelection.end === 'number'
          ) {
            input.setSelectionRange(savedSelection.start, savedSelection.end);
          }
        });
      }
    }

    waitingEl.append(article);
  }
  if (hasLiveCountdown) {
    ensureCountdownTimer();
  } else {
    updateCountdowns();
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

function renderLiveTurn(view) {
  const strip = document.getElementById('tray-live');
  const turn = view.active_turn;
  strip.hidden = !turn;
  if (!turn) return;
  const scope = turn.read_only ? 'Read-only' : 'Harness permissions';
  document.getElementById('tray-live-label').textContent =
    `Answering ${turn.peer_display} · ${scope}`;
}

function dialSelect(options, selected, onChange) {
  const select = document.createElement('select');
  for (const [value, label] of options) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    option.selected = value === selected;
    select.append(option);
  }
  select.addEventListener('change', () => onChange(select.value));
  return select;
}

function renderSessions(view) {
  const el = document.getElementById('tray-sessions');
  const rows = (view.sessions || []).filter((row) => row.shared);
  el.replaceChildren();
  el.hidden = rows.length === 0;
  for (const row of rows) {
    const shared = row.shared;
    const item = document.createElement('article');
    item.className = 'session-row';

    const head = document.createElement('div');
    head.className = 'session-head';
    const title = document.createElement('span');
    title.className = 'session-title';
    title.textContent = row.title;
    const stop = document.createElement('button');
    stop.type = 'button';
    stop.className = 'tray-btn decline-right';
    stop.textContent = shared.is_grantee ? 'Disconnect' : 'Stop sharing';
    stop.addEventListener('click', () => {
      void dispatchIntent({ intent: 'stop_sharing', session: shared.session });
    });
    head.append(title, stop);

    const sub = document.createElement('div');
    sub.className = 'session-sub';
    const peers = (shared.connected_peers || []).join(', ');
    sub.textContent = `${row.runs_in} · ${peers || 'Waiting for someone to connect'}`;

    const dial = document.createElement('div');
    dial.className = 'dial';
    const qLabel = document.createElement('span');
    qLabel.textContent = 'Questions go to';
    const questions = dialSelect(QUESTION_OPTIONS, shared.mode, (mode) => {
      void dispatchIntent({ intent: 'set_answering_mode', session: shared.session, mode });
    });
    const aLabel = document.createElement('span');
    aLabel.textContent = 'Actions without asking';
    const actions = dialSelect(ACTION_OPTIONS, shared.action_policy || '', (value) => {
      void dispatchIntent({
        intent: 'set_session_action_policy',
        session: shared.session,
        policy: value || null,
      });
    });
    dial.append(qLabel, questions, aLabel, actions);

    item.append(head, sub, dial);
    el.append(item);
  }
}

function renderTray(snapshot) {
  if (!snapshot || snapshot.screen !== 'tray') return;
  const view = snapshot.state;
  currentTray = view;
  renderLiveTurn(view);
  renderWaiting(view);
  renderSettingRequests(view);
  renderSessions(view);

  const pauseBtn = document.getElementById('tray-pause-toggle');
  pauseBtn.setAttribute('aria-checked', String(Boolean(view.paused)));
}

function renderBlockedCount(snapshot) {
  if (!snapshot || snapshot.screen !== 'activity') return;
  const items = snapshot.state.items || [];
  const redacted = items.reduce((sum, i) => sum + Math.max(0, Number(i.redactions || 0)), 0);
  const row = document.getElementById('tray-blocked-row');
  const label = document.getElementById('tray-blocked-label');
  if (redacted > 0) {
    label.textContent =
      redacted === 1
        ? '1 sensitive item redacted in recent activity'
        : `${redacted} sensitive items redacted in recent activity`;
    row.hidden = false;
  } else {
    row.hidden = true;
  }
}

async function refreshSnapshots() {
  const [trayRes, activityRes] = await Promise.all([
    fetch('/v1/snapshot/tray', { headers: authHeaders() }).catch(() => null),
    fetch('/v1/snapshot/activity', { headers: authHeaders() }).catch(() => null),
  ]);
  if (trayRes && trayRes.ok) renderTray(await trayRes.json());
  if (activityRes && activityRes.ok) renderBlockedCount(await activityRes.json());
}

function sleep(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function subscribeEvents() {
  let backoffMs = 500;
  let reconnecting = false;
  while (true) {
    try {
      const res = await fetch('/v1/events', {
        headers: authHeaders({ accept: 'text/event-stream' }),
      });
      if (res.ok && res.body) {
        if (reconnecting) {
          await refreshSnapshots();
        }
        reconnecting = true;
        backoffMs = 500;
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
      }
    } catch {
      // Reconnect quietly with exponential backoff when bridge restarts.
    }
    await sleep(backoffMs);
    backoffMs = Math.min(backoffMs * 2, 5000);
  }
}

async function init() {
  document.getElementById('tray-pause-toggle').addEventListener('click', () => {
    const next = !(currentTray && currentTray.paused);
    void dispatchIntent({ intent: 'set_paused', paused: next });
  });
  document.getElementById('tray-live-stop').addEventListener('click', () => {
    const turn = currentTray && currentTray.active_turn;
    if (turn) void dispatchIntent({ intent: 'stop_active_turn', session: turn.session });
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

  await refreshSnapshots();
  void subscribeEvents();
}

void init();
