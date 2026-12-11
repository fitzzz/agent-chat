import { Layout } from '../components/Layout';
import { SharedSessionsMap } from '../components/SharedSessionsMap';
import type { DashboardPage } from '../types/contracts';

export default function Dashboard(props: DashboardPage) {
  return (
    <Layout
      title="Shared sessions"
      subtitle="See which sessions you share and who can reach them."
    >
      <SharedSessionsMap
        ownerName={props.user_name}
        sessions={props.sessions ?? []}
        sessionMeta={props.session_meta ?? {}}
        inactiveSessions={props.inactive_sessions ?? []}
      />
    </Layout>
  );
}
