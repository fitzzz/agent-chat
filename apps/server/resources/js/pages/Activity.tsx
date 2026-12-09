import { Layout } from '../components/Layout';
import { ActivityTable } from '../components/ActivityTable';
import type { ActivityPage } from '../types/contracts';

export default function Activity(props: ActivityPage) {
  return (
    <Layout title="Activity">
      <p className="muted">Counts and outcomes only. Message content never reaches this server.</p>
      <ActivityTable events={props.events} />
    </Layout>
  );
}
