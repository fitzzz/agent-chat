import { useEffect, useState } from 'react';
import {
  MODE_LABELS,
  activityStatus,
  activitySummary,
  formatRelativeTime,
  initials,
} from '../shared';
import type { ActivityEventDto } from '../types/contracts';
import { ChevronRightIcon, CloseIcon, LockIcon } from './Icons';

export function ActivityTable({
  events,
  peerNames = {},
  sessionTitles = {},
}: {
  events: ActivityEventDto[];
  peerNames?: Record<string, string | undefined>;
  sessionTitles?: Record<string, string | undefined>;
}) {
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const selected = selectedIndex !== null ? (events[selectedIndex] ?? null) : null;

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setSelectedIndex(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  if (events.length === 0) {
    return (
      <div className="empty-state">
        <p className="empty-state-title">No activity yet</p>
        <p className="muted">
          Peer questions, automatic answers, and blocked requests appear here in plain English.
        </p>
      </div>
    );
  }

  const resolvePeer = (event: ActivityEventDto): string =>
    (event.peer && peerNames[event.peer]) || 'Peer';

  const resolveSession = (event: ActivityEventDto): string =>
    (event.shared_session && sessionTitles[event.shared_session]) || 'Shared session';

  return (
    <>
      <div className="data-table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th className="col-fit">Session</th>
              <th>What happened</th>
              <th className="col-fit">Person</th>
              <th className="col-fit">Status</th>
              <th className="col-fit col-right">When</th>
              <th className="col-fit" aria-label="Details" />
            </tr>
          </thead>
          <tbody>
            {events.map((event, index) => {
              const status = activityStatus(event.kind);
              const peerLabel = resolvePeer(event);
              const sessionLabel = resolveSession(event);
              const pillClass =
                status.tone === 'needs_you'
                  ? 'pill pill-needs-you'
                  : status.tone === 'blocked'
                    ? 'pill pill-blocked'
                    : 'pill pill-answered';
              return (
                <tr
                  key={`${event.at}-${index}`}
                  className={`clickable${selectedIndex === index ? ' selected' : ''}`}
                  tabIndex={0}
                  onClick={() => setSelectedIndex(index)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedIndex(index);
                    }
                  }}
                >
                  <td className="col-fit">{sessionLabel}</td>
                  <td className="cell-happened">{activitySummary(event.kind, event.outcome)}</td>
                  <td className="col-fit">
                    <span className="cell-person">
                      <span className="avatar" aria-hidden="true">
                        {initials(peerLabel)}
                      </span>
                      <span>{peerLabel}</span>
                    </span>
                  </td>
                  <td className="col-fit">
                    <span className={pillClass}>{status.label}</span>
                  </td>
                  <td className="col-fit col-right muted tabular">
                    {formatRelativeTime(event.at)}
                  </td>
                  <td className="col-fit cell-chevron">
                    <ChevronRightIcon />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Strictly READ-ONLY detail drawer (T-9: zero inline answering buttons) */}
      {selected && (
        <div
          className="drawer-scrim"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setSelectedIndex(null);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-label="Activity details">
            <div className="drawer-top">
              <span
                className={
                  activityStatus(selected.kind).tone === 'needs_you'
                    ? 'pill pill-needs-you'
                    : activityStatus(selected.kind).tone === 'blocked'
                      ? 'pill pill-blocked'
                      : 'pill pill-answered'
                }
              >
                {activityStatus(selected.kind).label}
              </span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close activity details"
                onClick={() => setSelectedIndex(null)}
              >
                <CloseIcon />
              </button>
            </div>

            <h2 className="drawer-title">{activitySummary(selected.kind, selected.outcome)}</h2>

            <div className="drawer-meta">
              <span>{resolvePeer(selected)}</span>
              <span>{resolveSession(selected)}</span>
              <span className="tabular">{formatRelativeTime(selected.at)}</span>
            </div>

            <section className="drawer-section">
              <span className="micro">Outcome</span>
              <p>
                {selected.kind === 'held_for_owner'
                  ? 'Paused for your review in the system tray on your computer. Approval controls stay in your local tray.'
                  : selected.kind === 'blocked_by_policy'
                    ? 'Stopped automatically by the safety guard on your computer before any reply left.'
                    : selected.kind === 'owner_declined'
                      ? 'You declined this request on your computer; no reply was sent.'
                      : selected.kind === 'owner_approved'
                        ? 'You approved this request on your computer.'
                        : selected.kind === 'redacted_outbound'
                          ? 'Sensitive values were redacted locally before outbound content was sent.'
                          : selected.kind === 'request_sent'
                            ? 'Your agent asked the peer on the other end of this session.'
                            : selected.answering_mode
                              ? selected.duration_ms > 0
                                ? `Handled using ${MODE_LABELS[selected.answering_mode]} in ${selected.duration_ms} ms.`
                                : `Handled using ${MODE_LABELS[selected.answering_mode]}.`
                              : selected.duration_ms > 0
                                ? `Completed in ${selected.duration_ms} ms.`
                                : 'Completed on your computer.'}
              </p>
            </section>

            <section className="drawer-section">
              <span className="micro">Safety checks</span>
              <div className="safety-item">
                <LockIcon />
                <span>End-to-end encrypted. Question and reply text never reach this server.</span>
              </div>
              <div className="safety-item">
                <LockIcon />
                <span>
                  {selected.redactions > 0
                    ? `${selected.redactions} private value${selected.redactions === 1 ? '' : 's'} automatically redacted before sending.`
                    : selected.kind === 'auto_answered' ||
                        selected.kind === 'request_received' ||
                        selected.kind === 'redacted_outbound'
                      ? 'No redactions were reported for this event.'
                      : 'No outbound reply was sent for this event.'}
                </span>
              </div>
            </section>
          </aside>
        </div>
      )}
    </>
  );
}
