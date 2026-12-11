import { router, useForm } from '@inertiajs/react';
import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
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
  const [addOpen, setAddOpen] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const addForm = useForm({ handle: '' });

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSelected(null);
        setAddOpen(false);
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

  const submitAddFriend = (event: FormEvent) => {
    event.preventDefault();
    addForm.post('/friends/request', {
      preserveScroll: true,
      onSuccess: () => {
        addForm.reset();
        setAddOpen(false);
      },
    });
  };

  const friendIds = new Set(props.friend_ids ?? []);
  const incomingRequests = props.incoming_requests ?? [];
  const outgoingRequests = props.outgoing_requests ?? [];
  const outgoingHandles = new Set(outgoingRequests.map((r) => r.handle));
  const incomingHandles = new Set(incomingRequests.map((r) => r.handle));

  // Show current user first, then alphabetical by display name.
  const sorted = [...props.participants].sort((a, b) => {
    const aSelf = a.handle === props.current_user_handle ? 1 : 0;
    const bSelf = b.handle === props.current_user_handle ? 1 : 0;
    if (aSelf !== bSelf) return bSelf - aSelf;
    return a.display_name.localeCompare(b.display_name);
  });

  const sharedByPeer = props.shared_sessions_by_peer ?? {};

  const requestFriend = (handle: string) => {
    router.post('/friends/request', { handle }, { preserveScroll: true });
  };

  // Prefix handles with `@` so legacy dot-only path segments cannot be normalized away by URL parsing.
  const friendPath = (handle: string, action: 'accept' | 'decline' | 'remove') =>
    `/friends/@${encodeURIComponent(handle)}/${action}`;

  const acceptFriend = (handle: string) => {
    router.post(friendPath(handle, 'accept'), {}, { preserveScroll: true });
  };

  const declineFriend = (handle: string) => {
    router.post(friendPath(handle, 'decline'), {}, { preserveScroll: true });
  };

  const removeFriend = (handle: string) => {
    router.post(
      friendPath(handle, 'remove'),
      {},
      {
        preserveScroll: true,
        onSuccess: () => setSelected(null),
      },
    );
  };

  return (
    <Layout
      title="Friends"
      subtitle="People you added as friends or share an active session with."
      action={
        <button
          type="button"
          className="btn"
          onClick={() => {
            setSelected(null);
            setAddOpen(true);
          }}
        >
          <span>Add friend</span>
          <ArrowRightIcon />
        </button>
      }
    >
      {incomingRequests.length > 0 && (
        <section style={{ marginBottom: 24 }} aria-label="Incoming friend requests">
          <p className="micro" style={{ marginBottom: 10 }}>
            Friend requests
          </p>
          <div className="data-table-wrap">
            <table className="data-table">
              <tbody>
                {incomingRequests.map((req) => (
                  <tr key={req.id}>
                    <td>
                      <span className="cell-person">
                        <span className="avatar" aria-hidden="true">
                          {initials(req.display_name)}
                        </span>
                        <span className="peer-conn-name">
                          <span>{req.display_name}</span>
                          <span className="peer-conn-sub">@{req.handle}</span>
                        </span>
                      </span>
                    </td>
                    <td className="col-fit">
                      <div className="btn-row">
                        <button
                          type="button"
                          className="btn small"
                          onClick={() => acceptFriend(req.handle)}
                        >
                          Accept
                        </button>
                        <button
                          type="button"
                          className="btn small secondary"
                          onClick={() => declineFriend(req.handle)}
                        >
                          Decline
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <div className="data-table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Person</th>
              <th>Shared sessions</th>
              <th className="col-fit">Status</th>
              <th className="col-fit" aria-label="Details" />
            </tr>
          </thead>
          <tbody>
            {sorted.map((person) => {
              const isSelf = person.handle === props.current_user_handle;
              const isFriend = friendIds.has(person.id);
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
                    setAddOpen(false);
                    setSelected(person);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setAddOpen(false);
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
                      {!isSelf && isFriend && <span className="pill">Friend</span>}
                      {!isSelf && !isFriend && <span className="pill">Session</span>}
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

      {outgoingRequests.length > 0 && (
        <section style={{ marginTop: 24 }} aria-label="Pending outgoing friend requests">
          <p className="micro" style={{ marginBottom: 10 }}>
            Pending sent requests
          </p>
          <div className="data-table-wrap">
            <table className="data-table">
              <tbody>
                {outgoingRequests.map((req) => (
                  <tr key={req.id}>
                    <td>
                      <span className="cell-person">
                        <span className="avatar" aria-hidden="true">
                          {initials(req.display_name)}
                        </span>
                        <span className="peer-conn-name">
                          <span>{req.display_name}</span>
                          <span className="peer-conn-sub">@{req.handle}</span>
                        </span>
                      </span>
                    </td>
                    <td className="col-fit">
                      <button
                        type="button"
                        className="btn small secondary"
                        onClick={() => declineFriend(req.handle)}
                      >
                        Cancel
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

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
              <span className="micro">
                {selected.handle === props.current_user_handle
                  ? 'You'
                  : friendIds.has(selected.id)
                    ? 'Friend'
                    : 'Session participant'}
              </span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close person details"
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

            {selected.handle !== props.current_user_handle && (
              <section className="drawer-section">
                <span className="micro">Friendship</span>
                {friendIds.has(selected.id) ? (
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => removeFriend(selected.handle)}
                  >
                    Remove friend
                  </button>
                ) : incomingHandles.has(selected.handle) ? (
                  <div className="btn-row">
                    <button
                      type="button"
                      className="btn"
                      onClick={() => acceptFriend(selected.handle)}
                    >
                      Accept friend request
                    </button>
                    <button
                      type="button"
                      className="btn secondary"
                      onClick={() => declineFriend(selected.handle)}
                    >
                      Decline
                    </button>
                  </div>
                ) : outgoingHandles.has(selected.handle) ? (
                  <p className="muted">Friend request sent. Waiting for @{selected.handle} to accept.</p>
                ) : (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => requestFriend(selected.handle)}
                  >
                    Add friend
                  </button>
                )}
              </section>
            )}
          </aside>
        </div>
      )}

      {addOpen && (
        <div
          className="drawer-scrim"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setAddOpen(false);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-label="Add friend">
            <div className="drawer-top">
              <span className="micro">Add friend</span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close add friend panel"
                onClick={() => setAddOpen(false)}
              >
                <CloseIcon />
              </button>
            </div>

            <h2 className="drawer-title">Add someone by handle</h2>
            <p className="muted">
              Enter their exact Agent Chat handle to send a friend request. People only see each other when they are friends or share an active session.
            </p>

            <form className="drawer-section" onSubmit={submitAddFriend}>
              <label className="field-label">
                <span>Handle</span>
                <input
                  className="text-input"
                  value={addForm.data.handle}
                  onChange={(e) => addForm.setData('handle', e.target.value)}
                  placeholder="lum"
                  autoCapitalize="none"
                  autoCorrect="off"
                />
              </label>
              {addForm.errors.handle && <p className="error-text">{addForm.errors.handle}</p>}
              <button type="submit" className="btn" disabled={addForm.processing}>
                <span>Send friend request</span>
                <ArrowRightIcon />
              </button>
            </form>

            <section className="drawer-section">
              <span className="micro">Not on Agent Chat yet?</span>
              <p className="muted">
                Share the install link below so they can install the local app and create an account.
              </p>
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
