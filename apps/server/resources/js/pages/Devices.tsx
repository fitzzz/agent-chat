import { Link, router, usePage } from '@inertiajs/react';
import { useEffect, useRef, useState } from 'react';
import { Layout } from '../components/Layout';
import { ArrowRightIcon, CheckIcon, TerminalComputerIcon } from '../components/Icons';
import type { SharedProps } from '../shared';
import { formatOsLabel, formatRelativeTime, isOnlineTimestamp } from '../shared';
import type { DevicesPage } from '../types/contracts';

export default function Devices(props: DevicesPage) {
  const { props: shared } = usePage<SharedProps>();
  const linkedDeviceId = shared.linking_device_id ?? null;
  const activeDevices = props.devices.filter((d) => !d.revoked);
  const firstOnline = activeDevices.find((d) => isOnlineTimestamp(d.last_seen_at));
  const initialId =
    (linkedDeviceId && props.devices.some((d) => d.id === linkedDeviceId) ? linkedDeviceId : null) ??
    firstOnline?.id ??
    activeDevices[0]?.id ??
    props.devices[0]?.id ??
    null;
  const [selectedId, setSelectedId] = useState<string | null>(initialId);

  const initialLinking =
    typeof window !== 'undefined' &&
    new URLSearchParams(window.location.search).get('linking') === '1' &&
    !linkedDeviceId;
  const [linking, setLinking] = useState(initialLinking);
  const initialActiveIdsRef = useRef<Set<string>>(new Set(activeDevices.map((d) => d.id)));
  const pollAttemptsRef = useRef(0);

  const clearLinkingUrl = () => {
    if (typeof window !== 'undefined' && window.location.search.includes('linking=')) {
      window.history.replaceState(window.history.state, '', '/devices');
    }
  };

  useEffect(() => {
    if (linkedDeviceId && props.devices.some((d) => d.id === linkedDeviceId)) {
      setSelectedId(linkedDeviceId);
      setLinking(false);
      clearLinkingUrl();
    }
  }, [linkedDeviceId, props.devices]);

  useEffect(() => {
    if (!linking) return;
    if (linkedDeviceId && props.devices.some((d) => d.id === linkedDeviceId)) {
      setSelectedId(linkedDeviceId);
      setLinking(false);
      clearLinkingUrl();
      return;
    }
    const newlyLinked = activeDevices.find((d) => !initialActiveIdsRef.current.has(d.id));
    if (newlyLinked) {
      setSelectedId(newlyLinked.id);
      setLinking(false);
      clearLinkingUrl();
      return;
    }
    if (pollAttemptsRef.current >= 15) {
      setLinking(false);
      clearLinkingUrl();
      return;
    }
    const timer = window.setTimeout(() => {
      pollAttemptsRef.current += 1;
      router.reload({ only: ['devices', 'linking_device_id'] });
    }, 1500);
    return () => window.clearTimeout(timer);
  }, [linking, linkedDeviceId, props.devices]);

  const selectedDevice =
    props.devices.find((d) => d.id === selectedId) ?? firstOnline ?? activeDevices[0] ?? props.devices[0] ?? null;

  const connectors = props.connectors ?? [];
  const enabledCount = connectors.filter((c) => c.enabled).length;
  const midpoint = Math.ceil(connectors.length / 2);
  const leftConnectors = connectors.slice(0, midpoint);
  const rightConnectors = connectors.slice(midpoint);
  const peers = props.peers ?? [];

  const isSelectedOnline = selectedDevice
    ? !selectedDevice.revoked && isOnlineTimestamp(selectedDevice.last_seen_at)
    : false;

  return (
    <Layout
      title="Devices"
      subtitle="Computers linked to your account and the tools connected on them."
      contextLabel="Local client"
      action={
        <Link href="/link" className="btn">
          <span>Link a device</span>
          <ArrowRightIcon />
        </Link>
      }
    >
      {props.devices.length > 1 && (
        <div className="device-switcher" role="tablist" aria-label="Your linked computers">
          {props.devices.map((device) => {
            const online = !device.revoked && isOnlineTimestamp(device.last_seen_at);
            return (
              <button
                key={device.id}
                type="button"
                role="tab"
                aria-selected={selectedDevice?.id === device.id}
                className={`device-tab${selectedDevice?.id === device.id ? ' active' : ''}`}
                onClick={() => setSelectedId(device.id)}
              >
                <span className={`status-dot${online ? ' online' : ''}`} />
                <span>{device.name}</span>
                {device.revoked && <span className="muted">(Removed)</span>}
              </button>
            );
          })}
        </div>
      )}

      {selectedDevice ? (
        <>
          {linking && (
            <div className="device-linking-banner" role="status">
              Finishing link with your new computer. It will appear here in a few seconds.
            </div>
          )}
          <section className="device-hero-card" aria-label="Selected device">
            <div className="device-hero-top">
              <div className="device-hero-identity">
                <TerminalComputerIcon size={36} />
                <div>
                  <p className="device-hero-name">{selectedDevice.name}</p>
                  <p className="device-hero-os">
                    {formatOsLabel(selectedDevice.os)}
                    {!selectedDevice.revoked && (
                      <>
                        {' · '}
                        <span className="tabular">
                          Last seen {formatRelativeTime(selectedDevice.last_seen_at)}
                        </span>
                      </>
                    )}
                  </p>
                </div>
              </div>

              <div className="device-hero-status">
                <span className="online-indicator">
                  <span className={`status-dot${isSelectedOnline ? ' online' : ''}`} />
                  <span>
                    {selectedDevice.revoked
                      ? 'Removed'
                      : isSelectedOnline
                        ? 'Connected'
                        : 'Offline'}
                  </span>
                </span>
                {!selectedDevice.revoked && (
                  <button
                    type="button"
                    className="btn small secondary"
                    onClick={() => router.post(`/devices/${selectedDevice.id}/revoke`)}
                  >
                    Remove
                  </button>
                )}
              </div>
            </div>

            <div className="device-hero-server">
              <span className="muted">Server:</span>
              <span>{props.server_url || 'Agent Chat server'}</span>
            </div>
          </section>
        </>
      ) : linking ? (
        <div className="empty-state" role="status" style={{ marginBottom: 28 }}>
          <p className="empty-state-title">Finishing link with your computer...</p>
          <p className="muted">
            Approved. Waiting a few seconds for your computer to finish signing in.
          </p>
        </div>
      ) : (
        <div className="empty-state" style={{ marginBottom: 28 }}>
          <p className="empty-state-title">No computers linked yet</p>
          <p className="muted">
            Install the local app on your computer and link it here to start sharing agent sessions.
          </p>
          <div className="btn-row">
            <Link href="/install" className="btn">
              Install local app
            </Link>
            <Link href="/link" className="btn secondary">
              Enter device code
            </Link>
          </div>
        </div>
      )}

      <div className="devices-two-col">
        <section aria-label="Connectors">
          <div className="section-bar">
            <h2 className="section-heading">Connectors</h2>
            <span className="muted tabular">
              {enabledCount} of {connectors.length} active across shared sessions
            </span>
          </div>
          <div className="connectors-grid">
            <div>
              {leftConnectors.map((connector) => (
                <div
                  key={connector.id}
                  className={`connector-row${connector.enabled ? ' enabled' : ''}`}
                >
                  <span className="connector-check" aria-hidden="true">
                    {connector.enabled ? <CheckIcon size={14} /> : null}
                  </span>
                  <span>{connector.name}</span>
                </div>
              ))}
            </div>
            <div>
              {rightConnectors.map((connector) => (
                <div
                  key={connector.id}
                  className={`connector-row${connector.enabled ? ' enabled' : ''}`}
                >
                  <span className="connector-check" aria-hidden="true">
                    {connector.enabled ? <CheckIcon size={14} /> : null}
                  </span>
                  <span>{connector.name}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <aside className="devices-rail" aria-label="Peer connections">
          <span className="micro">Peer connections</span>
          {peers.length === 0 ? (
            <p className="muted">Friends and people in your active sessions will appear here.</p>
          ) : (
            <div className="peer-conn-list">
              {peers.map((peer) => (
                <div key={peer.id} className="peer-conn-row">
                  <span>{peer.display_name}</span>
                  <span className="online-indicator">
                    <span className={`status-dot${peer.online ? ' online' : ''}`} />
                    <span className={peer.online ? undefined : 'muted'}>
                      {peer.online ? 'Online' : 'Offline'}
                    </span>
                  </span>
                </div>
              ))}
            </div>
          )}
        </aside>
      </div>
    </Layout>
  );
}
