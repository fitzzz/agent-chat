import { useForm } from '@inertiajs/react';
import { Layout } from '../components/Layout';
import type { LinkDevicePage } from '../types/contracts';

export default function LinkDevice(props: LinkDevicePage) {
  const form = useForm({ code: props.prefilled_code ?? '', decision: 'approve' });
  const decide = (decision: 'approve' | 'deny') => {
    form.transform((data) => ({ ...data, decision }));
    form.post('/link');
  };
  return (
    <Layout title="Link a device">
      <div className="card">
        {props.device_name ? (
          <>
            <p>
              <strong>{props.device_name}</strong> ({props.os}) wants to sign in as you.
            </p>
            {props.safety_number && (
              <p>
                Safety number: <code>{props.safety_number}</code>
              </p>
            )}
          </>
        ) : (
          <p>Enter the code your device shows.</p>
        )}
        <label>
          Code
          <input
            value={form.data.code}
            onChange={(e) => form.setData('code', e.target.value)}
            placeholder="BCDF-GHJK"
            autoCapitalize="characters"
          />
        </label>
        {form.errors.code && <p className="error">{form.errors.code}</p>}
        <button type="button" className="button" disabled={form.processing} onClick={() => decide('approve')}>
          Approve
        </button>
        <button type="button" className="button secondary" disabled={form.processing} onClick={() => decide('deny')}>
          Deny
        </button>
      </div>
    </Layout>
  );
}
