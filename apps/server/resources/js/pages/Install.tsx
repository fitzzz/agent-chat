import { useEffect, useRef, useState } from 'react';
import { Layout } from '../components/Layout';
import { DownloadIcon } from '../components/Icons';
import { downloadOsLabel } from '../shared';
import type { InstallCommand, InstallPage } from '../types/contracts';

export default function Install(props: InstallPage) {
  const [selectedOs, setSelectedOs] = useState<string>(props.install_commands[0]?.os ?? 'linux');
  const [copiedOs, setCopiedOs] = useState<string | null>(null);
  const [copiedServer, setCopiedServer] = useState(false);
  const cmdTimerRef = useRef<number | null>(null);
  const serverTimerRef = useRef<number | null>(null);
  const cmdSeqRef = useRef(0);

  useEffect(() => {
    return () => {
      if (cmdTimerRef.current !== null) window.clearTimeout(cmdTimerRef.current);
      if (serverTimerRef.current !== null) window.clearTimeout(serverTimerRef.current);
    };
  }, []);

  const selectedCommand: InstallCommand | undefined =
    props.install_commands.find((c) => c.os === selectedOs) ?? props.install_commands[0];

  const selectAndCopy = async (command: InstallCommand) => {
    setSelectedOs(command.os);
    const seq = ++cmdSeqRef.current;
    if (cmdTimerRef.current !== null) {
      window.clearTimeout(cmdTimerRef.current);
      cmdTimerRef.current = null;
    }
    setCopiedOs(null);
    try {
      await navigator.clipboard.writeText(command.command);
      if (cmdSeqRef.current !== seq) return;
      setCopiedOs(command.os);
      cmdTimerRef.current = window.setTimeout(() => {
        setCopiedOs((cur) => (cur === command.os ? null : cur));
        cmdTimerRef.current = null;
      }, 1800);
    } catch {
      if (cmdSeqRef.current === seq) setCopiedOs(null);
    }
  };

  const copyServer = async () => {
    if (serverTimerRef.current !== null) {
      window.clearTimeout(serverTimerRef.current);
      serverTimerRef.current = null;
    }
    try {
      await navigator.clipboard.writeText(props.server_url);
      setCopiedServer(true);
      serverTimerRef.current = window.setTimeout(() => {
        setCopiedServer(false);
        serverTimerRef.current = null;
      }, 1800);
    } catch {
      setCopiedServer(false);
    }
  };

  return (
    <Layout
      title="Install"
      subtitle="Install the local app on any computer, then sign in."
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
                  {copiedOs === selectedCommand.os ? 'Copied' : 'Copy command'}
                </button>
              </div>
              <div className="command-code">{selectedCommand.command}</div>
            </div>
          )}
        </section>

        <section className="step-card" aria-labelledby="step-server">
          <h2 id="step-server" className="section-heading">
            Step 2 · Sign in after installing
          </h2>
          <p className="muted">
            The local app connects to this server automatically. If you need the server address manually, copy it below.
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
