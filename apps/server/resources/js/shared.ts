// Shared helpers and Inertia page props for the Agent Chat web portal.
import type { ActionPolicy, ActivityEventKind, AnsweringMode } from './types/contracts';

export type SharedProps = {
  app_name: string;
  user: { handle: string; name: string } | null;
  insecure_http_warning: boolean;
  server_url?: string;
  flash?: { status?: string } | null;
  linking_device_id?: string | null;
};

// Dial 1, "Questions go to". `live_read_only` is the default for new accounts.
export const MODE_LABELS: Record<AnsweringMode, string> = {
  live_read_only: 'Auto-reply',
  ask_me_first: 'Ask me first',
  shared_context_only: 'Shared files only',
  read_only_side_helper: 'Silent side-helper',
};

export const MODE_DESCRIPTIONS: Record<AnsweringMode, string> = {
  live_read_only:
    'Clean questions go straight to your open agent under its normal harness permissions, with hard fences protecting secrets and configs.',
  ask_me_first: 'Pauses every incoming question in your system tray until you click Allow.',
  shared_context_only: 'Answers from files and notes you share. Asks before reading your private chat.',
  read_only_side_helper: 'A read-only copy of your live chat answers without interrupting your terminal.',
};

// Display order: the recommended default first.
export const MODE_ORDER: AnsweringMode[] = [
  'live_read_only',
  'ask_me_first',
  'shared_context_only',
  'read_only_side_helper',
];

export const RECOMMENDED_MODE: AnsweringMode = 'live_read_only';

// Dial 2, "Actions in this session". Ordered least to most privileged.
export const ACTION_POLICY_ORDER: ActionPolicy[] = [
  'ask_before_actions',
  'allow_own_computers',
  'allow_everyone_here',
];

export const ACTION_POLICY_LABELS: Record<ActionPolicy, string> = {
  ask_before_actions: 'Ask me first',
  allow_own_computers: 'My other computers',
  allow_everyone_here: 'Everyone connected here',
};

export const ACTION_POLICY_DESCRIPTIONS: Record<ActionPolicy, string> = {
  ask_before_actions:
    'Explicitly locks this session to read-only for automatic answers and pauses any requested file edit or command for your Allow or Decline.',
  allow_own_computers:
    'Your own linked computers can edit files and run commands here without asking. Everyone else still asks.',
  allow_everyone_here:
    'Anyone connected to this session can edit files and run commands here without asking.',
};

const ACTION_POLICY_RANK: Record<ActionPolicy, number> = {
  ask_before_actions: 0,
  allow_own_computers: 1,
  allow_everyone_here: 2,
};

// Law L8: true when moving from `current` to `next` grants more than before.
export function isActionPolicyWidening(current: ActionPolicy, next: ActionPolicy): boolean {
  return ACTION_POLICY_RANK[next] > ACTION_POLICY_RANK[current];
}

// The policy a session follows when it uses the account default.
export function accountActionPolicy(allowOwnComputerActions: boolean): ActionPolicy {
  return allowOwnComputerActions ? 'allow_own_computers' : 'ask_before_actions';
}

export type ActivityStatusKind = 'needs_you' | 'blocked' | 'answered';

export function activityStatus(kind: ActivityEventKind): {
  tone: ActivityStatusKind;
  label: string;
} {
  switch (kind) {
    case 'held_for_owner':
      return { tone: 'needs_you', label: 'Needs you' };
    case 'blocked_by_policy':
    case 'owner_declined':
      return { tone: 'blocked', label: 'Blocked' };
    case 'redacted_outbound':
      return { tone: 'answered', label: 'Redacted' };
    case 'owner_approved':
      return { tone: 'answered', label: 'Approved' };
    case 'auto_answered':
    case 'request_received':
      return { tone: 'answered', label: 'Answered' };
    case 'request_sent':
      return { tone: 'answered', label: 'Sent' };
  }
}

export function activitySummary(kind: ActivityEventKind, outcome: string): string {
  switch (kind) {
    case 'held_for_owner':
      return 'Waiting for your approval in the system tray';
    case 'blocked_by_policy':
      return 'Blocked request by safety policy';
    case 'owner_declined':
      return 'You declined this request';
    case 'owner_approved':
      return 'Approved on your computer';
    case 'redacted_outbound':
      return 'Redacted private values before sending';
    case 'auto_answered':
      return outcome === 'answered'
        ? 'Answered automatically from shared session'
        : `Answered automatically (${outcome.replaceAll('_', ' ')})`;
    case 'request_sent':
      return 'Asked peer';
    case 'request_received':
      return 'Answered peer';
  }
}

// The traffic label on a connected wire, identical on both ends of a tunnel (U+00B7 middle dot).
export function trafficLabel(sent: number, received: number): string {
  return `${sent} sent \u00B7 ${received} received`;
}

export function initials(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return '?';
  return trimmed.slice(0, 1).toUpperCase();
}

export function formatRelativeTime(ms: number, nowMs: number = Date.now()): string {
  const diffSec = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (diffSec < 60) return 'Just now';
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins} min ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs === 1 ? '1 hr ago' : `${hrs} hr ago`;
  const days = Math.floor(hrs / 24);
  return days === 1 ? '1 day ago' : `${days} days ago`;
}

export function isOnlineTimestamp(lastSeenMs: number, nowMs: number = Date.now()): boolean {
  return nowMs - lastSeenMs <= 90_000;
}

export function formatOsLabel(os: string): string {
  switch (os.toLowerCase()) {
    case 'linux':
      return 'Linux';
    case 'macos':
      return 'macOS';
    case 'windows':
      return 'Windows';
    default:
      return os;
  }
}

export function downloadOsLabel(os: string): string {
  switch (os.toLowerCase()) {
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
