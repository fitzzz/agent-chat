import { Head, Link, router, usePage } from '@inertiajs/react';
import type { ReactNode } from 'react';
import type { SharedProps } from '../shared';

const NAV: Array<[string, string]> = [
  ['/', 'Overview'],
  ['/sessions', 'Sessions'],
  ['/people', 'People'],
  ['/devices', 'Devices'],
  ['/activity', 'Activity'],
  ['/install', 'Install'],
  ['/settings', 'Settings'],
];

export function Layout({ title, children }: { title: string; children: ReactNode }) {
  const { props, url } = usePage<SharedProps>();
  return (
    <div className="shell">
      <Head title={title} />
      <header className="topbar">
        <strong>{props.app_name}</strong>
        <nav>
          {NAV.map(([href, label]) => (
            <Link key={href} href={href} className={url === href ? 'active' : undefined}>
              {label}
            </Link>
          ))}
        </nav>
        {props.user && (
          <button type="button" className="link" onClick={() => router.post('/logout')}>
            Sign out {props.user.handle}
          </button>
        )}
      </header>
      {props.insecure_http_warning && (
        <p className="banner warning">
          This server accepts device tokens over plain HTTP. Use it only on a trusted office network.
        </p>
      )}
      {props.flash?.status && <p className="banner">{props.flash.status}</p>}
      <main>
        <h1>{title}</h1>
        {children}
      </main>
    </div>
  );
}
