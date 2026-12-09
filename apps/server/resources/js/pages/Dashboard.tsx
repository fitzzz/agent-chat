import { Layout } from '../components/Layout';
import { ActivityTable } from '../components/ActivityTable';
import type { DashboardPage } from '../types/contracts';

export default function Dashboard(props: DashboardPage) {
  return (
    <Layout title={`Hi, ${props.user_name}`}>
      <section className="stats">
        <div>
          <span className="value">{props.active_sessions}</span>
          <span className="label">Shared sessions</span>
        </div>
        <div>
          <span className="value">{props.online_devices}</span>
          <span className="label">Devices online</span>
        </div>
        <div>
          <span className="value">{props.pending_setting_requests}</span>
          <span className="label">Waiting for your device</span>
        </div>
      </section>
      <h2>Recent activity</h2>
      <ActivityTable events={props.recent_activity} />
    </Layout>
  );
}
