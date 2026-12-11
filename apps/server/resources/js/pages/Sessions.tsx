import { usePage } from '@inertiajs/react';
import { Layout } from '../components/Layout';
import { SharedSessionsMap } from '../components/SharedSessionsMap';
import type { SharedProps } from '../shared';
import type { SessionsPage } from '../types/contracts';

export default function Sessions(props: SessionsPage) {
  const { props: shared } = usePage<SharedProps>();
  const ownerName = props.user_name || shared.user?.name || 'You';
  return (
    <Layout
      title="Shared sessions"
      subtitle="See which sessions you share and who can reach them."
    >
      <SharedSessionsMap
        ownerName={ownerName}
        sessions={props.sessions}
        sessionMeta={props.session_meta ?? {}}
        inactiveSessions={props.inactive_sessions ?? []}
      />
    </Layout>
  );
}
