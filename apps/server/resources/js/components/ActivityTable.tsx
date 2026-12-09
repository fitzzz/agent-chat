import type { ActivityEventDto, ActivityEventKind } from '../types/contracts';
import { MODE_LABELS, formatTime } from '../shared';

const KIND_LABELS: Record<ActivityEventKind, string> = {
  auto_answered: 'Answered automatically',
  held_for_owner: 'Held for you',
  owner_approved: 'You approved',
  owner_declined: 'You declined',
  blocked_by_policy: 'Blocked by policy',
  redacted_outbound: 'Redacted before sending',
};

export function ActivityTable({ events }: { events: ActivityEventDto[] }) {
  if (events.length === 0) return <p className="muted">Nothing yet.</p>;
  return (
    <table>
      <thead>
        <tr>
          <th>When</th>
          <th>What</th>
          <th>Mode</th>
          <th>Redactions</th>
          <th>Time</th>
        </tr>
      </thead>
      <tbody>
        {events.map((event, index) => (
          <tr key={`${event.at}-${index}`}>
            <td>{formatTime(event.at)}</td>
            <td>{KIND_LABELS[event.kind]}</td>
            <td>{event.answering_mode ? MODE_LABELS[event.answering_mode] : '—'}</td>
            <td>{event.redactions}</td>
            <td>{event.duration_ms} ms</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
