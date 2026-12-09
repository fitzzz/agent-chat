// Props shared with every dashboard page by `HandleInertiaRequests` (src/http/middleware.rs).
import type { AnsweringMode } from './types/contracts';

export type SharedProps = {
  app_name: string;
  user: { handle: string; name: string } | null;
  insecure_http_warning: boolean;
  flash?: { status?: string };
};

export const MODE_LABELS: Record<AnsweringMode, string> = {
  ask_me_first: 'Ask me first',
  shared_context_only: 'Shared context only',
  read_only_side_helper: 'Read-only side helper',
};

export const MODE_ORDER: AnsweringMode[] = ['ask_me_first', 'shared_context_only', 'read_only_side_helper'];

export function formatTime(ms: number): string {
  return new Date(ms).toLocaleString();
}
