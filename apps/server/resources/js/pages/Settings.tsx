import { Link, router } from '@inertiajs/react';
import { useEffect, useState } from 'react';
import { Layout } from '../components/Layout';
import { CheckIcon, ChevronRightIcon } from '../components/Icons';
import { MODE_DESCRIPTIONS, MODE_LABELS, MODE_ORDER } from '../shared';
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
      {/* 1. Company server FIRST (read-only + Copy URL on web portal) */}
      <section className="settings-band" aria-labelledby="heading-server">
        <div className="settings-band-head">
          <h2 id="heading-server" className="settings-band-title">
            Company server
          </h2>
          <p className="settings-band-desc">
            Where your team's directory and encrypted mailbox live.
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
            You are signed in to this server. To connect a computer to a different server, change it in the local app setup on that computer.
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
            How your agent answers in new shared sessions.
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
                    <span className="radio-card-title">{MODE_LABELS[mode]}</span>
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

      {/* 3. Notifications and tray THIRD (generous vertical gap between title and description) */}
      <section className="settings-band" aria-labelledby="heading-notifications">
        <div className="settings-band-head">
          <h2 id="heading-notifications" className="settings-band-title">
            Notifications and tray
          </h2>
          <p className="settings-band-desc">
            The tray icon always stays in your bar, so missed requests wait there.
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
    </Layout>
  );
}
