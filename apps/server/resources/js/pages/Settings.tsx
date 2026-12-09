import { Layout } from '../components/Layout';
import { MODE_LABELS } from '../shared';
import type { SettingsPage } from '../types/contracts';

export default function Settings(props: SettingsPage) {
  return (
    <Layout title="Settings">
      <dl className="card">
        <dt>Server address</dt>
        <dd>
          <code>{props.server_url}</code>
        </dd>
        <dt>New sessions start in</dt>
        <dd>{MODE_LABELS[props.default_answering_mode]}</dd>
        <dt>Connection</dt>
        <dd>{props.insecure_http_warning ? 'Plain HTTP (trusted LAN only)' : 'HTTPS'}</dd>
      </dl>
    </Layout>
  );
}
