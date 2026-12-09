import { Layout } from '../components/Layout';
import { ActivityTable } from '../components/ActivityTable';
import type { ActivityPage } from '../types/contracts';

export default function Activity(props: ActivityPage) {
  return (
    <Layout
      title="Activity"
      subtitle="Everything teammates asked your agents, newest first."
    >
      <ActivityTable
        events={props.events}
        peerNames={props.peer_names ?? {}}
        sessionTitles={props.session_titles ?? {}}
      />
    </Layout>
  );
}
