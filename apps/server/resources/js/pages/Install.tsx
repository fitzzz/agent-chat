import { useEffect, useRef, useState } from 'react';
import { Layout } from '../components/Layout';
import { DownloadIcon } from '../components/Icons';
import type { InstallCommand, InstallPage } from '../types/contracts';

export default function Install(props: InstallPage) {
  const [selectedOs, setSelectedOs] = useState<string>(props.install_commands[0]?.os ?? 'linux');
  const [copiedOs, setCopiedOs] = useState<string | null>(null);
  const cmdTimerRef = useRef<number | null>(null);
  const cmdSeqRef = useRef(0);

  useEffect(() => {
    return () => {
      if (cmdTimerRef.current !== null) window.clearTimeout(cmdTimerRef.current);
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

  return (
    <Layout
      title="Install"
      subtitle="Install the local app on Linux or macOS, then sign in."
      contextLabel="Local client"
    >
      <div className="walkthrough-steps">
        <section className="step-card" aria-labelledby="step-download">
          <h2 id="step-download" className="section-heading">
            Step 1 · Install on Linux or macOS
          </h2>
          <p className="muted">
            Copy the installer command, then run it in a terminal.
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
                  <span>Install on Linux or macOS</span>
                </button>
              );
            })}
          </div>

          {selectedCommand && (
            <div className="command-panel">
              <div className="command-panel-head">
                <span className="micro">{selectedCommand.label}</span>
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
            The local app connects to Agent Chat automatically after installation. Open the sign-in link it prints in your browser.
          </p>
        </section>
      </div>
    </Layout>
  );
}
