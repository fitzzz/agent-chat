import { Layout } from '../components/Layout';
import type { InstallPage } from '../types/contracts';

export default function Install(props: InstallPage) {
  return (
    <Layout title="Install">
      <p>
        Run the command for your system. It connects to <code>{props.server_url}</code> automatically.
      </p>
      <ul className="commands">
        {props.install_commands.map((command) => (
          <li key={command.os}>
            <strong>{command.label}</strong>
            <code>{command.command}</code>
          </li>
        ))}
      </ul>
    </Layout>
  );
}
