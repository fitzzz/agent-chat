import { Link, router } from '@inertiajs/react';
import { useEffect, useState } from 'react';
import { MODE_DESCRIPTIONS, MODE_LABELS, MODE_ORDER } from '../shared';
import type { AnsweringMode, ManagedSessionDto, SessionWebMetaDto } from '../types/contracts';
import {
  CheckIcon,
  CloseIcon,
  LaptopNodeIcon,
  TerminalComputerIcon,
  ToolIcon,
} from './Icons';

function pluralSessions(count: number): string {
  return count === 1 ? '1 shared session' : `${count} shared sessions`;
}

function edgeLabel(answered: number, activeGrants: number): string {
  if (activeGrants === 0) return 'Link sent';
  if (answered > 0) return `${answered} answered`;
  return 'Connected';
}

export function SharedSessionsMap({
  ownerName,
  sessions,
  sessionMeta,
}: {
  ownerName: string;
  sessions: ManagedSessionDto[];
  sessionMeta: Record<string, SessionWebMetaDto | undefined>;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selectedSession = sessions.find((s) => s.id === selectedId) ?? null;
  const selectedMeta = selectedSession ? sessionMeta[selectedSession.id] : undefined;
  const selectedPendingHolds = selectedSession
    ? Math.max(
        0,
        (selectedMeta?.needs_you_count ?? 0) -
          (selectedSession.pending_widening_request ? 1 : 0),
      )
    : 0;

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setSelectedId(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const chooseMode = (session: ManagedSessionDto, mode: AnsweringMode) => {
    router.post(`/sessions/${session.id}/mode`, { mode }, { preserveScroll: true });
  };

  const stopSharing = (session: ManagedSessionDto) => {
    router.post(
      `/sessions/${session.id}/stop`,
      {},
      {
        preserveScroll: true,
        onSuccess: () => setSelectedId(null),
      },
    );
  };

  if (sessions.length === 0) {
    return (
      <div className="empty-state">
        <p className="empty-state-title">No shared sessions yet</p>
        <p className="muted">
          Ask your agent in any terminal to share its current session with a teammate. It will appear here once shared.
        </p>
      </div>
    );
  }

  return (
    <>
      <div className="sessions-meta-bar">
        <span className="micro tabular">{pluralSessions(sessions.length)}</span>
      </div>

      <section className="map-canvas" aria-label="Shared sessions map">
        <div className="map-headers" aria-hidden="true">
          <span className="micro map-col-head left">Your agent</span>
          <span className="micro map-col-head center">Shared session</span>
          <span className="micro map-col-head right">Teammate</span>
        </div>

        <div className="map-stage">
          <div className="owner-node">
            <TerminalComputerIcon size={46} />
            <span className="node-name">{ownerName}</span>
          </div>

          <div className={`map-rows${sessions.length > 1 ? ' multi' : ''}`}>
            {sessions.map((session) => {
              const meta = sessionMeta[session.id];
              const peers = meta?.peers ?? [];
              const answered = meta?.answered_count ?? 0;
              const needsYou = meta?.needs_you_count ?? (session.pending_widening_request ? 1 : 0);
              const waitingForPeer = session.active_grants === 0 && peers.length === 0;
              const primaryPeer = peers[0];
              const extraPeers = peers.length > 1 ? ` +${peers.length - 1}` : '';

              return (
                <div key={session.id} className="map-row">
                  <div className="wire-left" aria-hidden="true" />

                  <button
                    type="button"
                    className={`session-card${selectedId === session.id ? ' selected' : ''}`}
                    onClick={() => setSelectedId(session.id)}
                  >
                    {needsYou > 0 && (
                      <span className="pill pill-needs-you corner-needs-you tabular">
                        {needsYou === 1 ? 'Needs you' : `${needsYou} Needs you`}
                      </span>
                    )}
                    <span className="session-card-title">{session.title}</span>
                    <span className="session-card-medium">
                      <ToolIcon size={13} />
                      <span>{session.runs_in}</span>
                    </span>
                  </button>

                  <div className={`wire-right${waitingForPeer ? ' dashed' : ''}`}>
                    <span className="edge-label tabular">
                      {edgeLabel(answered, session.active_grants)}
                    </span>
                  </div>

                  <div className={`peer-node${waitingForPeer ? ' waiting' : ''}`}>
                    <LaptopNodeIcon size={38} />
                    {primaryPeer ? (
                      <>
                        <span className="node-name">
                          {primaryPeer.display_name}
                          {extraPeers}
                        </span>
                        <span className="node-sub">
                          {primaryPeer.online ? 'Online' : 'Offline'}
                        </span>
                      </>
                    ) : (
                      <>
                        <span className="node-name">
                          {session.active_grants > 0
                            ? `${session.active_grants} ${session.active_grants === 1 ? 'teammate' : 'teammates'}`
                            : 'Waiting to join'}
                        </span>
                        <span className="node-sub">
                          {session.active_grants > 0 ? 'Connected' : 'Invite pending'}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {selectedSession && (
        <div
          className="drawer-scrim"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setSelectedId(null);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-label={selectedSession.title}>
            <div className="drawer-top">
              <span className="micro">Shared session</span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close session details"
                onClick={() => setSelectedId(null)}
              >
                <CloseIcon />
              </button>
            </div>

            <div>
              <h2 className="drawer-title">{selectedSession.title}</h2>
            </div>

            <div className="drawer-meta">
              <span>{selectedSession.runs_in}</span>
              <span>{selectedSession.device_name}</span>
              <span>{selectedSession.wakes_by_itself ? 'Wakes automatically' : 'Manual wake'}</span>
            </div>

            {selectedPendingHolds > 0 && (
              <section className="drawer-section">
                <span className="micro">Waiting for you</span>
                <div className="flash-banner" style={{ margin: 0 }}>
                  <span>
                    {selectedPendingHolds === 1
                      ? `1 request is waiting on ${selectedSession.device_name}.`
                      : `${selectedPendingHolds} requests are waiting on ${selectedSession.device_name}.`}{' '}
                    Approve or decline from the Agent Chat tray on {selectedSession.device_name} (this web server never sees message text).
                  </span>
                </div>
                <div className="btn-row">
                  <Link href="/activity" className="btn secondary">
                    View Activity
                  </Link>
                </div>
              </section>
            )}

            <section className="drawer-section">
              <span className="micro">Teammates with access</span>
              {selectedMeta && selectedMeta.peers.length > 0 ? (
                <div className="peer-conn-list">
                  {selectedMeta.peers.map((peer) => (
                    <div key={peer.participant} className="peer-conn-row">
                      <span>{peer.display_name}</span>
                      <span className="online-indicator">
                        <span className={`status-dot${peer.online ? ' online' : ''}`} />
                        <span>{peer.online ? 'Online' : 'Offline'}</span>
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="muted">
                  {selectedSession.active_grants > 0
                    ? `${selectedSession.active_grants} active teammate grants.`
                    : 'No teammate has redeemed the link yet.'}
                </p>
              )}
            </section>

            <section className="drawer-section">
              <span className="micro">Answering mode for this session</span>
              <p className="muted">
                Lowering a mode applies immediately. Raising it asks for one confirmation on {selectedSession.device_name}.
              </p>
              <div className="settings-band-body">
                {MODE_ORDER.map((mode) => {
                  const selected = mode === selectedSession.answering_mode;
                  return (
                    <button
                      key={mode}
                      type="button"
                      className={`radio-card${selected ? ' selected' : ''}`}
                      onClick={() => chooseMode(selectedSession, mode)}
                    >
                      <span className="radio-card-top">
                        <span className="radio-card-title">{MODE_LABELS[mode]}</span>
                        <span className="radio-circle" aria-hidden="true">
                          {selected && <CheckIcon size={11} />}
                        </span>
                      </span>
                      <span className="radio-card-desc">{MODE_DESCRIPTIONS[mode]}</span>
                    </button>
                  );
                })}
              </div>
              {selectedSession.pending_widening_request && (
                <div className="flash-banner" style={{ margin: 0 }}>
                  <span>Waiting for your confirmation on {selectedSession.device_name}.</span>
                </div>
              )}
            </section>

            <section className="drawer-section">
              <span className="micro">Access control</span>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn danger-outline"
                  onClick={() => stopSharing(selectedSession)}
                >
                  Stop sharing session
                </button>
              </div>
            </section>
          </aside>
        </div>
      )}
    </>
  );
}
