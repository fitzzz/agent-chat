// Crisp monochrome inline SVG icons (zero external icon CDNs, exact stroke rhythm).

type IconProps = {
  size?: number;
  className?: string;
};

export function BrandMark({ size = 24, className }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 28 28" fill="none" className={className} aria-hidden="true">
      <path d="M4 3h20v17H12l-6 5v-5H4V3Z" fill="#2455ef" />
      <rect x="8" y="9" width="4" height="4" fill="#fff" />
      <rect x="16" y="9" width="4" height="4" fill="#fff" />
      <rect x="10" y="16" width="8" height="2" fill="#fff" />
    </svg>
  );
}

export function BrandWordmark({ height = 18, className }: { height?: number; className?: string }) {
  return (
    <svg
      height={height}
      viewBox="0 0 110 17"
      fill="none"
      className={className}
      style={{ width: 'auto', display: 'block', transform: 'translateY(1px)' }}
      aria-hidden="true"
    >
      <path
        fill="currentColor"
        fillRule="evenodd"
        d="M77 0h3v5h1v-1h5v1h1v1h1v8h-3v-7h-5v7h-3zM53 1h3v3h3v3h-3v4h3v3h-4v-1h-1v-1h-1v-5h-2v-3h2zM104 1h3v3h3v3h-3v4h3v3h-4v-1h-1v-1h-1v-5h-2v-3h2zM1 4h8v1h1v1h1v8h-9v-1h-1v-1h-1v-3h1v-1h1v-1h6v-1h-7zM15 4h9v12h-1v1h-8v-1h-1v-1h7v-2h-6v-1h-1v-1h-1v-5h1v-1h1zM28 4h7v1h1v1h1v4h-8v2h5v-1h3v1h-1v1h-1v1h-7v-1h-1v-1h-1v-6h1v-1h1zM39 4h3v1h1v-1h5v1h1v1h1v8h-3v-7h-5v7h-3zM67 4h7v1h1v2h-3v-1h-4v6h4v-1h3v2h-1v1h-7v-1h-1v-1h-1v-6h1v-1h1zM91 4h8v1h1v1h1v8h-9v-1h-1v-1h-1v-3h1v-1h1v-1h6v-1h-7zM17 6h-1v5h5v-5zM30 6h-1v2h5v-2zM4 10h-1v2h5v-2zM94 10h-1v2h5v-2z"
      />
    </svg>
  );
}

export function SessionsIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="2" y="6.5" width="4" height="5" rx="1" />
      <rect x="12" y="2.5" width="4" height="4.5" rx="1" />
      <rect x="12" y="11" width="4" height="4.5" rx="1" />
      <path d="M6 9h3m0-4.25v8.5M9 4.75h3M9 13.25h3" />
    </svg>
  );
}

export function ActivityIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2 9.5h3l2-5 3.5 9 2-4H16" />
    </svg>
  );
}

export function PeopleIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="7" cy="6" r="2.6" />
      <path d="M2.5 14.5c.6-2.4 2.4-3.7 4.5-3.7s3.9 1.3 4.5 3.7" />
      <circle cx="12.8" cy="6.6" r="2" />
      <path d="M12.6 10.9c1.5.2 2.7 1.3 3.2 3.1" />
    </svg>
  );
}

export function SettingsIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2.5 5h13M2.5 9h13M2.5 13h13" />
      <circle cx="6.5" cy="5" r="1.7" fill="#ffffff" />
      <circle cx="11.5" cy="9" r="1.7" fill="#ffffff" />
      <circle cx="7.5" cy="13" r="1.7" fill="#ffffff" />
    </svg>
  );
}

export function DeviceIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="2.2" y="3" width="13.6" height="9.2" rx="1.5" />
      <path d="M6.5 15h5M9 12.2V15" />
    </svg>
  );
}

export function DownloadIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M9 2.5v9M5.5 8.5L9 12l3.5-3.5M3 14.8h12" />
    </svg>
  );
}

export function TerminalComputerIcon({ size = 44 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" fill="none" stroke="currentColor" strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="6" y="8" width="36" height="24" rx="2.5" />
      <rect x="10.5" y="12.5" width="27" height="15" rx="1" strokeWidth="1.6" />
      <path d="M15 17.5l3 2.5-3 2.5M20.5 22.5h5" strokeWidth="1.9" />
      <path d="M18 32v5M30 32v5M12 37h24" />
    </svg>
  );
}

export function LaptopNodeIcon({ size = 38 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 44 44" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="9" y="10" width="26" height="18" rx="2" />
      <path d="M5 32h34M9 28l-3 4M35 28l3 4" />
      <path d="M15 17l2.5 2-2.5 2M20 21h4" strokeWidth="1.8" />
    </svg>
  );
}

export function ToolIcon({ size = 14 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="2" y="2.5" width="12" height="11" rx="2" />
      <path d="M5 6.5l2 1.7-2 1.7M8.5 10h2.5" />
    </svg>
  );
}

export function CheckIcon({ size = 14 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M3.2 8.4l3.1 3.1 6.5-6.8" />
    </svg>
  );
}

export function ChevronRightIcon({ size = 14, className }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <path d="M6 3.5L10.5 8 6 12.5" />
    </svg>
  );
}

export function ArrowRightIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M3 8h9.5M8.8 4.2L12.6 8l-3.8 3.8" />
    </svg>
  );
}

export function ChevronDownIcon({ size = 13 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M4 6l4 4 4-4" />
    </svg>
  );
}

export function CloseIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" aria-hidden="true">
      <path d="M4 4l8 8M12 4l-8 8" />
    </svg>
  );
}

export function LockIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="3" y="7" width="10" height="7" rx="1.5" />
      <path d="M5.5 7V5a2.5 2.5 0 015 0v2" />
    </svg>
  );
}

export function MenuIcon({ size = 18 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" aria-hidden="true">
      <path d="M3 5h12M3 9h12M3 13h12" />
    </svg>
  );
}

export function PortalIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="2" y="2.5" width="12" height="11" rx="2" />
      <path d="M2 5.8h12" />
    </svg>
  );
}
