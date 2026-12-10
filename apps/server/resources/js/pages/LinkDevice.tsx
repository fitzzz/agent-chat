import { useForm } from '@inertiajs/react';
import { Layout } from '../components/Layout';
import { formatOsLabel } from '../shared';
import type { LinkDevicePage } from '../types/contracts';

export default function LinkDevice(props: LinkDevicePage) {
  const hasCallback = Boolean(props.callback_url && props.callback_state);
  const showDirectApprove = Boolean(hasCallback && props.device_name && props.prefilled_code);
  const form = useForm({
    code: props.prefilled_code ?? '',
    decision: 'approve',
    callback: props.callback_url ?? '',
    state: props.callback_state ?? '',
  });
  const decide = (decision: 'approve' | 'deny') => {
    form.transform((data) => ({ ...data, decision }));
    form.post('/link');
  };
  return (
    <Layout
      title="Link a device"
      subtitle={
        showDirectApprove
          ? 'Confirm signing in on this computer. Your browser will return to the terminal automatically.'
          : 'Confirm the pairing code shown in your local app.'
      }
      contextLabel="Local client"
    >
      <div className="link-device-card">
        {props.device_name ? (
          <>
            <p>
              <strong>{props.device_name}</strong> ({props.os ? formatOsLabel(props.os) : 'Unknown OS'}) wants to sign in as you.
            </p>
            {props.safety_number && (
              <div>
                <p className="micro" style={{ marginBottom: 6 }}>
                  Device safety number
                </p>
                <div className="safety-code-box tabular">{props.safety_number}</div>
              </div>
            )}
          </>
        ) : (
          <p className="muted">Enter the 8-character code displayed on your computer.</p>
        )}

        {!showDirectApprove && (
          <label className="field-label">
            <span>Code</span>
            <input
              className="text-input tabular"
              value={form.data.code}
              onChange={(e) => form.setData('code', e.target.value)}
              placeholder="BCDF-GHJK"
              autoCapitalize="characters"
            />
          </label>
        )}
        {form.errors.code && <p className="error-text">{form.errors.code}</p>}

        <div className="btn-row">
          <button
            type="button"
            className="btn"
            disabled={form.processing}
            onClick={() => decide('approve')}
          >
            Approve device
          </button>
          <button
            type="button"
            className="btn secondary"
            disabled={form.processing}
            onClick={() => decide('deny')}
          >
            Decline
          </button>
        </div>
      </div>
    </Layout>
  );
}
