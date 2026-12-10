import { Head, Link, router, usePage } from '@inertiajs/react';
import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import type { SharedProps } from '../shared';
import { initials } from '../shared';
import {
  ActivityIcon,
  BrandMark,
  ChevronDownIcon,
  DeviceIcon,
  DownloadIcon,
  MenuIcon,
  PeopleIcon,
  PortalIcon,
  SessionsIcon,
  SettingsIcon,
} from './Icons';

type NavItem = {
  href: string;
  label: string;
  icon: ReactNode;
  matches: (url: string) => boolean;
};

const WORKSPACE_NAV: NavItem[] = [
  {
    href: '/',
    label: 'Shared sessions',
    icon: <SessionsIcon />,
    matches: (url) => url === '/' || url.startsWith('/sessions'),
  },
  {
    href: '/activity',
    label: 'Activity',
    icon: <ActivityIcon />,
    matches: (url) => url.startsWith('/activity'),
  },
  {
    href: '/people',
    label: 'Friends',
    icon: <PeopleIcon />,
    matches: (url) => url.startsWith('/people') || url.startsWith('/friends'),
  },
  {
    href: '/settings',
    label: 'Settings',
    icon: <SettingsIcon />,
    matches: (url) => url.startsWith('/settings'),
  },
];

const CLIENT_NAV: NavItem[] = [
  {
    href: '/devices',
    label: 'Devices',
    icon: <DeviceIcon />,
    matches: (url) => url.startsWith('/devices') || url.startsWith('/link'),
  },
  {
    href: '/install',
    label: 'Install',
    icon: <DownloadIcon />,
    matches: (url) => url.startsWith('/install'),
  },
];

export function Layout({
  title,
  subtitle,
  action,
  contextLabel = 'Web portal',
  children,
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  contextLabel?: string;
  children: ReactNode;
}) {
  const { props, url } = usePage<SharedProps>();
  const [profileOpen, setProfileOpen] = useState(false);
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [copiedServer, setCopiedServer] = useState(false);

  const profileRef = useRef<HTMLDivElement>(null);
  const workspaceRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onPointerDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (profileRef.current && !profileRef.current.contains(target)) {
        setProfileOpen(false);
      }
      if (workspaceRef.current && !workspaceRef.current.contains(target)) {
        setWorkspaceOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setProfileOpen(false);
        setWorkspaceOpen(false);
        setMobileNavOpen(false);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const serverUrl = props.server_url ?? '';
  const copyServer = async () => {
    if (!serverUrl) return;
    try {
      await navigator.clipboard.writeText(serverUrl);
      setCopiedServer(true);
      window.setTimeout(() => setCopiedServer(false), 1800);
    } catch {
      // Clipboard unavailable in non-secure test contexts.
    }
  };

  return (
    <>
      <Head title={title} />
      <header className="topbar">
        <Link href="/" className="brand-cell">
          <BrandMark size={24} />
          <span>{props.app_name}</span>
        </Link>
        <div className="topbar-main">
          <div className="topbar-context">
            <button
              type="button"
              className="mobile-menu-btn"
              aria-label="Toggle navigation"
              onClick={() => setMobileNavOpen((open) => !open)}
            >
              <MenuIcon />
            </button>
            <PortalIcon />
            <span>{contextLabel}</span>
          </div>

          {props.user && (
            <div className="profile-wrap" ref={profileRef}>
              <button
                type="button"
                className="profile-btn"
                aria-expanded={profileOpen}
                aria-haspopup="menu"
                onClick={() => {
                  setProfileOpen((open) => !open);
                  setWorkspaceOpen(false);
                }}
              >
                <span className="avatar" aria-hidden="true">
                  {initials(props.user.name)}
                </span>
                <span>{props.user.name}</span>
                <ChevronDownIcon />
              </button>

              {profileOpen && (
                <div className="popover popover-top-right" role="menu" aria-label="Account menu">
                  <div className="popover-header">
                    <span className="popover-title">{props.user.name}</span>
                    <span className="popover-sub">@{props.user.handle}</span>
                  </div>
                  <Link
                    href="/devices"
                    className="popover-item"
                    role="menuitem"
                    onClick={() => setProfileOpen(false)}
                  >
                    <span>Your devices</span>
                  </Link>
                  <Link
                    href="/settings"
                    className="popover-item"
                    role="menuitem"
                    onClick={() => setProfileOpen(false)}
                  >
                    <span>Settings</span>
                  </Link>
                  <button
                    type="button"
                    className="popover-item danger"
                    role="menuitem"
                    onClick={() => router.post('/logout')}
                  >
                    <span>Sign out</span>
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </header>

      <div className="app-shell">
        <aside className={`sidebar${mobileNavOpen ? ' mobile-open' : ''}`} aria-label="Primary navigation">
          <nav className="sidebar-nav">
            <div className="nav-group">
              <span className="micro nav-group-label">Workspace</span>
              {WORKSPACE_NAV.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`nav-link${item.matches(url) ? ' active' : ''}`}
                  onClick={() => setMobileNavOpen(false)}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </Link>
              ))}
            </div>

            <div className="nav-group">
              <span className="micro nav-group-label">Local client</span>
              {CLIENT_NAV.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`nav-link${item.matches(url) ? ' active' : ''}`}
                  onClick={() => setMobileNavOpen(false)}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </Link>
              ))}
            </div>
          </nav>

          <div className="sidebar-footer" ref={workspaceRef}>
            {workspaceOpen && (
              <div className="popover popover-bottom-left" role="menu" aria-label="Workspace details">
                <div className="popover-header">
                  <span className="popover-title">{props.app_name}</span>
                  <span className="popover-sub">{serverUrl || 'Agent Chat server'}</span>
                </div>
                {serverUrl && (
                  <button type="button" className="popover-item" role="menuitem" onClick={copyServer}>
                    <span>{copiedServer ? 'Server address copied' : 'Copy server address'}</span>
                  </button>
                )}
                <Link
                  href="/install"
                  className="popover-item"
                  role="menuitem"
                  onClick={() => setWorkspaceOpen(false)}
                >
                  <span>Install on another computer</span>
                </Link>
                <Link
                  href="/settings"
                  className="popover-item"
                  role="menuitem"
                  onClick={() => setWorkspaceOpen(false)}
                >
                  <span>Workspace settings</span>
                </Link>
              </div>
            )}

            <button
              type="button"
              className="workspace-trigger"
              aria-expanded={workspaceOpen}
              aria-haspopup="menu"
              onClick={() => {
                setWorkspaceOpen((open) => !open);
                setProfileOpen(false);
              }}
            >
              <span className="workspace-mark" aria-hidden="true">
                <BrandMark size={16} />
              </span>
              <span className="workspace-meta">
                <span className="workspace-name">{props.app_name}</span>
                <span className="workspace-sub">Server details</span>
              </span>
              <ChevronDownIcon />
            </button>
          </div>
        </aside>

        <main className="main-col">
          {props.insecure_http_warning && (
            <div className="flash-banner warning" role="alert">
              <span>This server accepts device tokens over plain HTTP. Use it only on a trusted office network.</span>
            </div>
          )}
          {props.flash?.status && (
            <div className="flash-banner" role="status">
              <span>{props.flash.status}</span>
            </div>
          )}

          <div className="page-wrap">
            <div className="page-head">
              <div className="page-head-text">
                <h1 className="page-title">{title}</h1>
                {subtitle && <p className="page-subtitle">{subtitle}</p>}
              </div>
              {action && <div>{action}</div>}
            </div>
            {children}
          </div>
        </main>
      </div>
    </>
  );
}
