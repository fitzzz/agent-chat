import { router } from '@inertiajs/react';
import { Layout } from '../components/Layout';
import { MODE_LABELS, MODE_ORDER } from '../shared';
import type { AnsweringMode, ManagedSessionDto, SessionsPage } from '../types/contracts';

function ModeSwitch({ session }: { session: ManagedSessionDto }) {
  const current = MODE_ORDER.indexOf(session.answering_mode);
  const choose = (mode: AnsweringMode) =>
    router.post(`/sessions/${session.id}/mode`, { mode }, { preserveScroll: true });
  return (
    <div className="segmented" role="radiogroup" aria-label="Answering mode">
      {MODE_ORDER.map((mode, index) => (
        <button
          key={mode}
          type="button"
          role="radio"
          aria-checked={mode === session.answering_mode}
          className={mode === session.answering_mode ? 'selected' : undefined}
          onClick={() => choose(mode)}
          title={index > current ? 'Needs a confirmation on the device' : 'Applies right away'}
        >
          {MODE_LABELS[mode]}
        </button>
      ))}
    </div>
  );
}

export default function Sessions(props: SessionsPage) {
  return (
    <Layout title="Sessions">
      <p className="muted">
        Lowering a session's mode applies right away. Raising it asks for one confirmation on the device that runs it.
      </p>
      {props.sessions.length === 0 && <p className="muted">You aren't sharing any sessions.</p>}
      {props.sessions.map((session) => (
        <article key={session.id} className="card">
          <header>
            <h2>{session.title}</h2>
            <span className="muted">
              {session.runs_in} on {session.device_name} · {session.active_grants} people
            </span>
          </header>
          <ModeSwitch session={session} />
          {session.pending_widening_request && (
            <p className="banner">Waiting for a confirmation on {session.device_name}.</p>
          )}
          <button type="button" className="button secondary" onClick={() => router.post(`/sessions/${session.id}/stop`)}>
            Stop sharing
          </button>
        </article>
      ))}
    </Layout>
  );
}
