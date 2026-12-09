import { Layout } from '../components/Layout';
import type { PeoplePage } from '../types/contracts';

export default function People(props: PeoplePage) {
  return (
    <Layout title="People">
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Handle</th>
            <th>Devices</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {props.participants.map((person) => (
            <tr key={person.id}>
              <td>{person.display_name}</td>
              <td>@{person.handle}</td>
              <td>{person.devices.map((device) => device.name).join(', ') || '—'}</td>
              <td>{person.online ? 'Online' : 'Offline'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Layout>
  );
}
