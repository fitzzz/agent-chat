import { Link, router } from '@inertiajs/react';
import { Layout } from '../components/Layout';
import { formatTime } from '../shared';
import type { DevicesPage } from '../types/contracts';

export default function Devices(props: DevicesPage) {
  return (
    <Layout title="Devices">
      <p>
        <Link href="/link" className="button">
          Link a device
        </Link>
      </p>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>System</th>
            <th>Last seen</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {props.devices.map((device) => (
            <tr key={device.id} className={device.revoked ? 'muted' : undefined}>
              <td>{device.name}</td>
              <td>{device.os}</td>
              <td>{device.revoked ? 'Removed' : formatTime(device.last_seen_at)}</td>
              <td>
                {!device.revoked && (
                  <button type="button" className="link" onClick={() => router.post(`/devices/${device.id}/revoke`)}>
                    Remove
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Layout>
  );
}
