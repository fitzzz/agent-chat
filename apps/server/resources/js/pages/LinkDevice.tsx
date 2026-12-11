import { router, useForm } from '@inertiajs/react';
import { Layout } from '../components/Layout';
import { formatOsLabel } from '../shared';
import type { LinkDevicePage } from '../types/contracts';

function normalizeCode(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
}

export default function LinkDevice(props: LinkDevicePage) {
  const hasCallback = Boolean(props.callback_url && props.callback_state);
  const showDirectApprove = Boolean(hasCallback && props.device_name && props.prefilled_code);
  const form = useForm({
    code: props.prefilled_code ?? '',
    decision: 'approve',
    callback: props.callback_url ?? '',
    state: props.callback_state ?? '',
  });
  const previewCode = normalizeCode(props.prefilled_code ?? '');
  const currentCode = normalizeCode(form.data.code);
  const previewMatchesCurrent =
    Boolean(props.device_name) && previewCode.length > 0 && currentCode === previewCode;

  const lookupCode = () => {
    if (!currentCode) return;
    router.get('/link', { code: form.data.code }, { preserveState: false });
  };

  const decide = (decision: 'approve' | 'deny') => {
    if (!previewMatchesCurrent) return;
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
        {previewMatchesCurrent && props.device_name ? (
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
          <p className="muted">
            {props.prefilled_code && !props.device_name
              ? 'No active device sign-in matched that code. Check the code on your computer and try again.'
              : 'Enter the 8-character code displayed on your computer, then look up the device to verify its safety number before approving.'}
          </p>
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
          {previewMatchesCurrent ? (
            <>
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
            </>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={form.processing || currentCode.length < 8}
              onClick={lookupCode}
            >
              Look up device
            </button>
          )}
        </div>
      </div>
    </Layout>
  );
}
