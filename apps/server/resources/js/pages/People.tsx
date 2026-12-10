import { useEffect, useState } from 'react';
import { Layout } from '../components/Layout';
import { ArrowRightIcon, ChevronRightIcon, CloseIcon } from '../components/Icons';
import { formatOsLabel, initials, isOnlineTimestamp } from '../shared';
import type { DeviceRecord, DirectoryParticipant, PeoplePage } from '../types/contracts';

function formatSharedCount(count: number): string {
  if (count === 0) return 'None yet';
  return count === 1 ? 'You share 1 session' : `You share ${count} sessions`;
}

function deviceStatus(device: DeviceRecord): string {
  return isOnlineTimestamp(device.last_seen_at) ? 'Online' : 'Offline';
}

// "workstation · Online, office-pc · Offline"
function devicesLine(devices: DeviceRecord[]): string {
  return devices.map((device) => `${device.name} \u00B7 ${deviceStatus(device)}`).join(', ');
}

export default function People(props: PeoplePage) {
  const [selected, setSelected] = useState<DirectoryParticipant | null>(null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSelected(null);
        setInviteOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const installUrl = props.server_url ? `${props.server_url}/install` : '/install';

  const copyInviteLink = async () => {
    try {
      await navigator.clipboard.writeText(installUrl);
      setCopiedUrl(true);
      window.setTimeout(() => setCopiedUrl(false), 1800);
    } catch {
      // Clipboard unavailable.
    }
  };

  // Show current user first, then alphabetical by display name (matching Opus Team directory).
  const sorted = [...props.participants].sort((a, b) => {
    const aSelf = a.handle === props.current_user_handle ? 1 : 0;
    const bSelf = b.handle === props.current_user_handle ? 1 : 0;
    if (aSelf !== bSelf) return bSelf - aSelf;
    return a.display_name.localeCompare(b.display_name);
  });

  const sharedByPeer = props.shared_sessions_by_peer ?? {};

  return (
    <Layout
      title="Team directory"
      subtitle="People signed in to your team server."
      action={
        <button
          type="button"
          className="btn"
          onClick={() => {
            setSelected(null);
            setInviteOpen(true);
          }}
        >
          <span>Invite teammate</span>
          <ArrowRightIcon />
        </button>
      }
    >
      <div className="data-table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Teammate</th>
              <th>Shared sessions</th>
              <th className="col-fit">Status</th>
              <th className="col-fit" aria-label="Details" />
            </tr>
          </thead>
          <tbody>
            {sorted.map((person) => {
              const isSelf = person.handle === props.current_user_handle;
              // With 2+ linked computers your own row lists each one, so sessions shared between
              // your own computers have a clear home on this page.
              const showOwnDevices = isSelf && person.devices.length >= 2;
              const sharedList = sharedByPeer[person.id] ?? [];
              const sharedLabel = isSelf
                ? formatSharedCount(props.own_shared_session_count ?? 0)
                : sharedList.length > 0
                  ? sharedList.join(', ')
                  : 'None yet';
              const isNone = sharedLabel === 'None yet' || isSelf;
              return (
                <tr
                  key={person.id}
                  className={`clickable${selected?.id === person.id ? ' selected' : ''}`}
                  tabIndex={0}
                  onClick={() => {
                    setInviteOpen(false);
                    setSelected(person);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setInviteOpen(false);
                      setSelected(person);
                    }
                  }}
                >
                  <td>
                    <span className="cell-person">
                      <span className="avatar" aria-hidden="true">
                        {initials(person.display_name)}
                      </span>
                      <span className="peer-conn-name">
                        <span>{person.display_name}</span>
                        {showOwnDevices && (
                          <span className="peer-conn-sub">{devicesLine(person.devices)}</span>
                        )}
                      </span>
                      {isSelf && <span className="pill pill-you">You</span>}
                    </span>
                  </td>
                  <td className={isNone ? 'muted' : undefined}>{sharedLabel}</td>
                  <td className="col-fit">
                    <span className="online-indicator">
                      <span className={`status-dot${person.online ? ' online' : ''}`} />
                      <span className={person.online ? undefined : 'muted'}>
                        {person.online ? 'Online' : 'Offline'}
                      </span>
                    </span>
                  </td>
                  <td className="col-fit cell-chevron">
                    <ChevronRightIcon />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {selected && (
        <div
          className="drawer-scrim"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setSelected(null);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-label={selected.display_name}>
            <div className="drawer-top">
              <span className="micro">Teammate</span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close teammate details"
                onClick={() => setSelected(null)}
              >
                <CloseIcon />
              </button>
            </div>

            <div className="cell-person">
              <span className="avatar" aria-hidden="true">
                {initials(selected.display_name)}
              </span>
              <div>
                <h2 className="drawer-title">{selected.display_name}</h2>
                <p className="muted">@{selected.handle}</p>
              </div>
            </div>

            <section className="drawer-section">
              <span className="micro">Status</span>
              <span className="online-indicator">
                <span className={`status-dot${selected.online ? ' online' : ''}`} />
                <span>{selected.online ? 'Online' : 'Offline'}</span>
              </span>
            </section>

            <section className="drawer-section">
              <span className="micro">Shared sessions</span>
              {selected.handle === props.current_user_handle &&
              (sharedByPeer[selected.id] ?? []).length === 0 ? (
                <p className="muted">{formatSharedCount(props.own_shared_session_count ?? 0)}.</p>
              ) : (sharedByPeer[selected.id] ?? []).length > 0 ? (
                <div className="peer-conn-list">
                  {(sharedByPeer[selected.id] ?? []).map((title) => (
                    <div key={title} className="peer-conn-row">
                      <span>{title}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="muted">
                  None yet. Ask your agent in any terminal to share a session with {selected.display_name}.
                </p>
              )}
            </section>

            <section className="drawer-section">
              <span className="micro">Linked computers</span>
              {selected.devices.length === 0 ? (
                <p className="muted">No active computers linked yet.</p>
              ) : (
                <div className="peer-conn-list">
                  {selected.devices.map((device) => (
                    <div key={device.id} className="peer-conn-row">
                      <span className="peer-conn-name">
                        <span>{device.name}</span>
                        <span className="peer-conn-sub">{formatOsLabel(device.os)}</span>
                      </span>
                      <span className="online-indicator">
                        <span
                          className={`status-dot${isOnlineTimestamp(device.last_seen_at) ? ' online' : ''}`}
                        />
                        <span>{deviceStatus(device)}</span>
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </aside>
        </div>
      )}

      {inviteOpen && (
        <div
          className="drawer-scrim"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setInviteOpen(false);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-label="Invite teammate">
            <div className="drawer-top">
              <span className="micro">Invite teammate</span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close invite panel"
                onClick={() => setInviteOpen(false)}
              >
                <CloseIcon />
              </button>
            </div>

            <h2 className="drawer-title">Add someone to this server</h2>
            <p className="muted">
              Send your teammate the install link below. Once they install the local app and sign in to this team server, you can share any agent session with them directly from chat.
            </p>

            <section className="drawer-section">
              <span className="micro">Install link</span>
              <div className="server-readonly-row">
                <div className="server-readonly-box">{installUrl}</div>
                <button type="button" className="btn secondary" onClick={copyInviteLink}>
                  {copiedUrl ? 'Copied' : 'Copy link'}
                </button>
              </div>
            </section>
          </aside>
        </div>
      )}
    </Layout>
  );
}
