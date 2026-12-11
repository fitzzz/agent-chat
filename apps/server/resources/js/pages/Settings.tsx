import { Link, router, useForm } from '@inertiajs/react';
import { type FormEvent, useEffect, useState } from 'react';
import { Layout } from '../components/Layout';
import { CheckIcon, ChevronRightIcon } from '../components/Icons';
import { MODE_DESCRIPTIONS, MODE_LABELS, MODE_ORDER, RECOMMENDED_MODE } from '../shared';
import type { AnsweringMode, SettingsPage } from '../types/contracts';

type LocalPrefs = {
  notifications: boolean;
  trayCount: boolean;
  startAtLogin: boolean;
};

function ToggleControl({
  title,
  description,
  value,
  onChange,
}: {
  title: string;
  description: string;
  value: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <div className="toggle-row">
      <div className="toggle-copy">
        <span className="toggle-title">{title}</span>
        <span className="toggle-desc">{description}</span>
      </div>
      <div className="seg-switch" role="radiogroup" aria-label={title}>
        <button
          type="button"
          role="radio"
          aria-checked={!value}
          className={`seg-option${!value ? ' active' : ''}`}
          onClick={() => onChange(false)}
        >
          Off
        </button>
        <button
          type="button"
          role="radio"
          aria-checked={value}
          className={`seg-option${value ? ' active' : ''}`}
          onClick={() => onChange(true)}
        >
          On
        </button>
      </div>
    </div>
  );
}

export default function Settings(props: SettingsPage) {
  const [copiedServer, setCopiedServer] = useState(false);
  const passwordForm = useForm({
    current_password: '',
    new_password: '',
    new_password_confirmation: '',
  });
  const submitPassword = (event: FormEvent) => {
    event.preventDefault();
    passwordForm.post('/settings/password', {
      preserveScroll: true,
      onSuccess: () => passwordForm.reset(),
    });
  };
  const [defaultMode, setDefaultMode] = useState<AnsweringMode>(props.default_answering_mode);
  const [prefs, setPrefs] = useState<LocalPrefs>({
    notifications: props.notifications_enabled ?? true,
    trayCount: props.tray_count_enabled ?? true,
    startAtLogin: props.start_at_login ?? true,
  });

  useEffect(() => {
    setDefaultMode(props.default_answering_mode);
    setPrefs({
      notifications: props.notifications_enabled ?? true,
      trayCount: props.tray_count_enabled ?? true,
      startAtLogin: props.start_at_login ?? true,
    });
  }, [
    props.default_answering_mode,
    props.notifications_enabled,
    props.tray_count_enabled,
    props.start_at_login,
  ]);

  const saveSettings = (nextMode: AnsweringMode, nextPrefs: LocalPrefs) => {
    setDefaultMode(nextMode);
    setPrefs(nextPrefs);
    router.post(
      '/settings',
      {
        default_answering_mode: nextMode,
        notifications_enabled: nextPrefs.notifications,
        tray_count_enabled: nextPrefs.trayCount,
        start_at_login: nextPrefs.startAtLogin,
      },
      { preserveScroll: true },
    );
  };

  // Law L8: OFF applies at once; ON waits for one confirmation on a linked computer, so the
  // switch keeps showing the server's value until that confirmation lands.
  const setOwnComputerActions = (next: boolean) => {
    router.post(
      '/settings/action-policy',
      { allow_own_computer_actions: next },
      { preserveScroll: true },
    );
  };

  const copyServer = async () => {
    try {
      await navigator.clipboard.writeText(props.server_url);
      setCopiedServer(true);
      window.setTimeout(() => setCopiedServer(false), 1800);
    } catch {
      // Clipboard unavailable.
    }
  };

  const sessions = props.sessions ?? [];
  const overridden = sessions.filter((session) => session.answering_mode !== defaultMode);

  return (
    <Layout
      title="Settings"
      subtitle="Your defaults for every shared session and this computer."
    >
      {/* 1. Relay server FIRST (read-only + Copy URL on web portal) */}
      <section className="settings-band" aria-labelledby="heading-server">
        <div className="settings-band-head">
          <h2 id="heading-server" className="settings-band-title">
            Server
          </h2>
          <p className="settings-band-desc">
            Where your account and encrypted mailbox live.
          </p>
        </div>

        <div className="settings-band-body">
          <div className="server-readonly-row">
            <div className="server-readonly-box">{props.server_url}</div>
            <button type="button" className="btn secondary" onClick={copyServer}>
              {copiedServer ? 'Copied' : 'Copy URL'}
            </button>
          </div>
          <p className="muted">
            You are signed in to this server. To connect a computer to a different server, pass --server in the local app setup on that computer.
          </p>
        </div>
      </section>

      {/* 2. Default answering mode SECOND (Opus radio cards + sessions using a different mode) */}
      <section className="settings-band" aria-labelledby="heading-mode">
        <div className="settings-band-head">
          <h2 id="heading-mode" className="settings-band-title">
            Default answering mode
          </h2>
          <p className="settings-band-desc">
            Saved account preference for new shared sessions when synced by the local app.
          </p>
        </div>

        <div className="settings-band-body">
          <div className="radio-grid" role="radiogroup" aria-labelledby="heading-mode">
            {MODE_ORDER.map((mode) => {
              const selected = mode === defaultMode;
              return (
                <button
                  key={mode}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  className={`radio-card${selected ? ' selected' : ''}`}
                  onClick={() => saveSettings(mode, prefs)}
                >
                  <span className="radio-card-top">
                    <span className="radio-card-title">
                      {MODE_LABELS[mode]}
                      {mode === RECOMMENDED_MODE && (
                        <span className="pill pill-you radio-card-badge">Recommended</span>
                      )}
                    </span>
                    <span className="radio-circle" aria-hidden="true">
                      {selected && <CheckIcon size={11} />}
                    </span>
                  </span>
                  <span className="radio-card-desc">{MODE_DESCRIPTIONS[mode]}</span>
                </button>
              );
            })}
          </div>

          {overridden.length > 0 && (
            <div className="override-list">
              <span className="micro">Sessions using a different mode</span>
              {overridden.map((session) => (
                <Link key={session.id} href="/sessions" className="override-row">
                  <span>{session.title}</span>
                  <span className="override-mode">
                    <span>{MODE_LABELS[session.answering_mode]}</span>
                    <ChevronRightIcon />
                  </span>
                </Link>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* 3. Account-wide action policy (OFF by default; widening asks once on a computer) */}
      <section className="settings-band" aria-labelledby="heading-actions">
        <div className="settings-band-head">
          <h2 id="heading-actions" className="settings-band-title">
            Actions
          </h2>
          <p className="settings-band-desc">
            What a connected agent may change on this account's computers without asking.
          </p>
        </div>

        <div className="settings-band-body">
          <div>
            <ToggleControl
              title="Actions from my other computers"
              description="Allow your other linked computers to edit files and run commands in your shared sessions without asking each time. Off by default. Turning this on asks for one confirmation on your computer."
              value={props.allow_own_computer_actions ?? false}
              onChange={setOwnComputerActions}
            />
          </div>
          {props.pending_account_policy_request && (
            <div className="flash-banner" style={{ margin: 0 }}>
              <span>
                Waiting for your confirmation on one of your computers. Open the Agent Chat panel there and choose Allow.
              </span>
            </div>
          )}
          <p className="muted">
            Each shared session can still choose its own setting from Shared sessions.
          </p>
        </div>
      </section>

      {/* 4. Notifications and tray FOURTH (generous vertical gap between title and description) */}
      <section className="settings-band" aria-labelledby="heading-notifications">
        <div className="settings-band-head">
          <h2 id="heading-notifications" className="settings-band-title">
            Notifications and tray
          </h2>
          <p className="settings-band-desc">
            Account preferences applied locally by supported desktop clients. The tray icon stays in your bar so missed requests wait there.
          </p>
        </div>

        <div className="settings-band-body">
          <div>
            <ToggleControl
              title="Desktop notifications"
              description="A short alert when a request needs you."
              value={prefs.notifications}
              onChange={(notifications) =>
                saveSettings(defaultMode, { ...prefs, notifications })
              }
            />
            <ToggleControl
              title="Count on the tray icon"
              description="Shows how many requests are waiting."
              value={prefs.trayCount}
              onChange={(trayCount) =>
                saveSettings(defaultMode, { ...prefs, trayCount })
              }
            />
            <ToggleControl
              title="Start at login"
              description="Keeps the tray ready after a restart."
              value={prefs.startAtLogin}
              onChange={(startAtLogin) =>
                saveSettings(defaultMode, { ...prefs, startAtLogin })
              }
            />
          </div>
        </div>
      </section>

      {/* 5. Account password */}
      <section className="settings-band" aria-labelledby="heading-password">
        <div className="settings-band-head">
          <h2 id="heading-password" className="settings-band-title">
            Password
          </h2>
          <p className="settings-band-desc">
            Update the password you use to sign in and link computers.
          </p>
        </div>

        <form className="settings-band-body" onSubmit={submitPassword}>
          <label className="field-label">
            <span>Current password</span>
            <input
              className="text-input"
              type="password"
              value={passwordForm.data.current_password}
              onChange={(e) => passwordForm.setData('current_password', e.target.value)}
              autoComplete="current-password"
            />
          </label>
          {passwordForm.errors.current_password && (
            <p className="error-text">{passwordForm.errors.current_password}</p>
          )}
          <label className="field-label">
            <span>New password (12+ characters, up to 72 bytes)</span>
            <input
              className="text-input"
              type="password"
              value={passwordForm.data.new_password}
              onChange={(e) => passwordForm.setData('new_password', e.target.value)}
              autoComplete="new-password"
            />
          </label>
          {passwordForm.errors.new_password && (
            <p className="error-text">{passwordForm.errors.new_password}</p>
          )}
          <label className="field-label">
            <span>Confirm new password</span>
            <input
              className="text-input"
              type="password"
              value={passwordForm.data.new_password_confirmation}
              onChange={(e) =>
                passwordForm.setData('new_password_confirmation', e.target.value)
              }
              autoComplete="new-password"
            />
          </label>
          {passwordForm.errors.new_password_confirmation && (
            <p className="error-text">{passwordForm.errors.new_password_confirmation}</p>
          )}
          <div>
            <button type="submit" className="btn" disabled={passwordForm.processing}>
              Update password
            </button>
          </div>
        </form>
      </section>
    </Layout>
  );
}
