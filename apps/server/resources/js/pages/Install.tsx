import { useState } from 'react';
import { Layout } from '../components/Layout';
import { DownloadIcon } from '../components/Icons';
import { downloadOsLabel } from '../shared';
import type { InstallCommand, InstallPage } from '../types/contracts';

export default function Install(props: InstallPage) {
  const [selectedOs, setSelectedOs] = useState<string>(props.install_commands[0]?.os ?? 'linux');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedServer, setCopiedServer] = useState(false);

  const selectedCommand: InstallCommand | undefined =
    props.install_commands.find((c) => c.os === selectedOs) ?? props.install_commands[0];

  const selectAndCopy = async (command: InstallCommand) => {
    setSelectedOs(command.os);
    try {
      await navigator.clipboard.writeText(command.command);
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      // Clipboard unavailable.
    }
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

  return (
    <Layout
      title="Install"
      subtitle="Install the local app on any computer, then sign in with this team server."
      contextLabel="Local client"
    >
      <div className="walkthrough-steps">
        <section className="step-card" aria-labelledby="step-download">
          <h2 id="step-download" className="section-heading">
            Step 1 · Download for your computer
          </h2>
          <p className="muted">
            Pick your operating system below to copy its installer command.
          </p>
          <div className="os-buttons">
            {props.install_commands.map((command) => {
              const active = command.os === selectedCommand?.os;
              return (
                <button
                  key={command.os}
                  type="button"
                  className={`btn${active ? '' : ' secondary'}`}
                  onClick={() => selectAndCopy(command)}
                >
                  <DownloadIcon size={15} />
                  <span>{downloadOsLabel(command.os)}</span>
                </button>
              );
            })}
          </div>

          {selectedCommand && (
            <div className="command-panel">
              <div className="command-panel-head">
                <span className="micro">{selectedCommand.label} installer</span>
                <button
                  type="button"
                  className="btn small secondary"
                  onClick={() => selectAndCopy(selectedCommand)}
                >
                  {copiedCmd ? 'Copied' : 'Copy command'}
                </button>
              </div>
              <div className="command-code">{selectedCommand.command}</div>
            </div>
          )}
        </section>

        <section className="step-card" aria-labelledby="step-server">
          <h2 id="step-server" className="section-heading">
            Step 2 · Enter this company server after installing
          </h2>
          <p className="muted">
            The installer pre-fills this address automatically. If the app asks for your server, paste the link below.
          </p>
          <div className="server-readonly-row">
            <div className="server-readonly-box">{props.server_url}</div>
            <button type="button" className="btn secondary" onClick={copyServer}>
              {copiedServer ? 'Copied' : 'Copy server'}
            </button>
          </div>
        </section>
      </div>
    </Layout>
  );
}
