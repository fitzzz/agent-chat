// Monochrome brand marks for harnesses and host apps (viewBox 0 0 24 24, ~2px optical padding,
// currentColor, inline SVG only). Sources are recorded per icon in BRAND_ICON_META.sourceProvenance;
// optical fixes over the raw marks: 2-decimal path data, a 3-unit OpenCode frame, and a thin
// same-colour stroke on the hairline-detailed Codex, Zed, and Cursor marks so every glyph carries
// the same weight at 14 px.
import type { ReactElement, ReactNode, SVGProps } from 'react';

export type BrandIconId = 'agy' | 'claude' | 'codex' | 'opencode' | 'cursor' | 'zed' | 'gemini' | 'goose' | 'crush' | 'pi' | 'herdr' | 'paseo' | 't3code' | 'generic';
export type BrandIconKind = 'harness' | 'host' | 'fallback';

export interface BrandIconMeta {
  id: BrandIconId;
  label: string;
  aliases: readonly string[];
  kind: BrandIconKind;
  sourceProvenance: string;
}

export const BRAND_ICON_META: Record<BrandIconId, BrandIconMeta> = {
  agy: {
    id: 'agy',
    label: 'Antigravity',
    aliases: ['agy', 'antigravity', 'antigravity-cli'],
    kind: 'harness',
    sourceProvenance:
      'Official Antigravity mark from Paseo bundled plugin (builtin-plugins/antigravity-provider/icon.svg); baked its scale/translate transform and refit to 24 box.',
  },
  claude: {
    id: 'claude',
    label: 'Claude Code',
    aliases: ['claude', 'claude-code', 'claude-code-acp', 'anthropic'],
    kind: 'harness',
    sourceProvenance:
      'Claude Code pixel-mascot silhouette from Herdr repo website/assets/agent-icons/claude.svg (brand orange fill dropped -> currentColor).',
  },
  codex: {
    id: 'codex',
    label: 'Codex',
    aliases: ['codex', 'openai', 'openai-codex'],
    kind: 'harness',
    sourceProvenance:
      'OpenAI/Codex knot mark from Paseo bundled plugin (builtin-plugins/codex-usage-source/icon.svg).',
  },
  opencode: {
    id: 'opencode',
    label: 'OpenCode',
    aliases: ['opencode', 'sst-opencode'],
    kind: 'harness',
    sourceProvenance:
      'OpenCode square-frame mark from Herdr repo website/assets/agent-icons/opencode.svg (cross-checked against Paseo opencode-go glyph).',
  },
  cursor: {
    id: 'cursor',
    label: 'Cursor',
    aliases: ['cursor', 'cursor-agent'],
    kind: 'harness',
    sourceProvenance:
      'Official Cursor cube mark from Paseo bundled plugin (builtin-plugins/cursor-usage-source/icon.svg).',
  },
  zed: {
    id: 'zed',
    label: 'Zed',
    aliases: ['zed', 'zed-editor', 'zed-industries'],
    kind: 'harness',
    sourceProvenance:
      'Simple Icons 14.0.0 "zedindustries" (CC0) fetched via cdn.jsdelivr.net; no local SVG (Paseo ships raster zed.png only).',
  },
  gemini: {
    id: 'gemini',
    label: 'Gemini CLI',
    aliases: ['gemini', 'gemini-cli', 'google-gemini'],
    kind: 'harness',
    sourceProvenance:
      'Simple Icons 14.0.0 "googlegemini" sparkle (CC0) fetched via cdn.jsdelivr.net.',
  },
  goose: {
    id: 'goose',
    label: 'Goose',
    aliases: ['goose', 'block-goose'],
    kind: 'harness',
    sourceProvenance:
      'Goose mark from Paseo bundled plugin (builtin-plugins/goose-provider/icon.svg).',
  },
  crush: {
    id: 'crush',
    label: 'Crush',
    aliases: ['crush', 'charm-crush', 'charmbracelet-crush'],
    kind: 'harness',
    sourceProvenance:
      'Charmbracelet Crush "heartbit" pixel-heart mascot from github.com/charmbracelet/crush internal/oauth/callback/heartbit.svg; recoloured to monochrome with eyes/mouth cut out (evenodd).',
  },
  pi: {
    id: 'pi',
    label: 'Pi',
    aliases: ['pi', 'pi-agent', 'pi-coding-agent'],
    kind: 'harness',
    sourceProvenance:
      'Pi "π" block mark from Herdr repo website/assets/agent-icons/pi.svg (white fill -> currentColor).',
  },
  herdr: {
    id: 'herdr',
    label: 'Herdr',
    aliases: ['herdr', 'herdr-app'],
    kind: 'host',
    sourceProvenance:
      'Herdr ram logo from local repo ~/Work/Repos/herdr/assets/logo.svg (Apache-2.0); background tile dropped, potrace transform baked, fill -> currentColor.',
  },
  paseo: {
    id: 'paseo',
    label: 'Paseo',
    aliases: ['paseo', 'getpaseo'],
    kind: 'host',
    sourceProvenance:
      'Paseo butterfly mark from github.com/getpaseo/paseo assets/brand/marks/paseo-black.svg (same mark as local app icon).',
  },
  t3code: {
    id: 't3code',
    label: 'T3 Code',
    aliases: ['t3code', 't3-code', 't3', 'pingdotgg-t3code'],
    kind: 'host',
    sourceProvenance:
      'T3 wordmark from github.com/pingdotgg/t3code apps/docs/public/logo.svg (same path as the iOS T3Mark asset).',
  },
  generic: {
    id: 'generic',
    label: 'Agent',
    aliases: ['generic', 'unknown', 'agent', 'terminal'],
    kind: 'fallback',
    sourceProvenance:
      'Original minimal terminal-prompt mark drawn for Agent Chat (rounded frame + chevron + cursor); no third-party source.',
  },
};

type IconProps = Omit<SVGProps<SVGSVGElement>, 'viewBox' | 'children'> & {
  size?: number | string;
  title?: string;
};

function Svg({ size = 14, title, children, ...rest }: IconProps & { children: ReactNode }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="currentColor"
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
      {...rest}
    >
      {title ? <title>{title}</title> : null}
      {children}
    </svg>
  );
}

export function AgyIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M20.13 20.79C21.24 21.63 22.92 21.07 21.38 19.54 16.78 15.07 17.75 2.79 12.03 2.79 6.31 2.79 7.28 15.07 2.68 19.54 1 21.21 2.82 21.63 3.94 20.79 8.26 17.86 7.98 12.7 12.03 12.7 16.08 12.7 15.8 17.86 20.13 20.79Z" />
    </Svg>
  );
}

export function ClaudeIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M19.5 10.71H22V13.29H19.5V15.82H18.26V18.25H17V15.82H15.76V18.25H14.5V15.82H9.5V18.25H8.24V15.82H7V18.25H5.74V15.82H4.5V13.29H2V10.71H4.5V5.75H19.5V10.71ZM7 10.71H8.24V8.34H7V10.71ZM15.76 10.71H17V8.34H15.76V10.71Z" fillRule="evenodd" clipRule="evenodd" />
    </Svg>
  );
}

export function CodexIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M20.68 10.19C21.14 8.83 20.99 7.33 20.25 6.09 19.14 4.19 16.92 3.22 14.75 3.68 13.78 2.6 12.39 1.99 10.94 2 8.72 2 6.75 3.41 6.07 5.49 4.65 5.77 3.42 6.66 2.69 7.91 1.58 9.8 1.84 12.2 3.32 13.81 2.86 15.17 3.01 16.67 3.75 17.91 4.86 19.81 7.08 20.78 9.25 20.33 10.22 21.4 11.61 22.01 13.06 22 15.28 22.01 17.25 20.59 17.93 18.51 19.35 18.23 20.58 17.34 21.31 16.09 22.42 14.2 22.17 11.8 20.68 10.18V10.19ZM13.06 20.69C12.17 20.69 11.32 20.39 10.63 19.83 10.66 19.81 10.71 19.78 10.75 19.76L14.79 17.46C15 17.34 15.12 17.13 15.12 16.89V11.28L16.82 12.25C16.84 12.26 16.85 12.28 16.86 12.29V16.94C16.85 19.01 15.16 20.69 13.06 20.69ZM4.9 17.25C4.46 16.49 4.3 15.6 4.45 14.74 4.48 14.76 4.53 14.79 4.57 14.81L8.6 17.11C8.81 17.23 9.06 17.23 9.27 17.11L14.19 14.31V16.25C14.19 16.27 14.18 16.29 14.17 16.3L10.09 18.63C8.27 19.66 5.95 19.04 4.9 17.25H4.9ZM3.84 8.56C4.29 7.8 4.99 7.22 5.82 6.92L5.81 7.06V11.66C5.81 11.89 5.94 12.11 6.14 12.22L11.07 15.03 9.37 16C9.35 16.01 9.33 16.02 9.31 16.01L5.23 13.68C3.41 12.64 2.79 10.35 3.84 8.56H3.84ZM17.85 11.78L12.93 8.97 14.63 8C14.65 7.99 14.67 7.98 14.69 7.99L18.77 10.32C20.59 11.36 21.21 13.65 20.16 15.44 19.71 16.2 19.01 16.78 18.18 17.08V12.35C18.18 12.11 18.06 11.9 17.85 11.78ZM19.55 9.26C19.51 9.24 19.47 9.21 19.43 9.19L15.39 6.89C15.19 6.77 14.93 6.77 14.73 6.89L9.8 9.69V7.75C9.8 7.73 9.81 7.71 9.83 7.7L13.91 5.38C15.73 4.34 18.05 4.96 19.1 6.75 19.54 7.51 19.7 8.4 19.55 9.26H19.55ZM8.88 12.72L7.17 11.75C7.15 11.74 7.14 11.72 7.14 11.7V7.05C7.14 4.98 8.84 3.31 10.94 3.31 11.83 3.31 12.68 3.62 13.37 4.18 13.34 4.19 13.28 4.22 13.25 4.24L9.21 6.54C9 6.66 8.88 6.87 8.88 7.11L8.88 12.72V12.72ZM9.8 10.75L12 9.5 14.19 10.75V13.25L12 14.5 9.8 13.25V10.75Z" fillRule="evenodd" clipRule="evenodd" stroke="currentColor" strokeWidth={0.6} strokeLinejoin="round" />
    </Svg>
  );
}

export function OpenCodeIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M17 5H7V19H17V5ZM20 22H4V2H20V22Z" fillRule="evenodd" clipRule="evenodd" />
    </Svg>
  );
}

export function CursorIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M20.42 6.73L12.42 2.11C12.16 1.96 11.84 1.96 11.58 2.11L3.58 6.73C3.36 6.86 3.23 7.09 3.23 7.34V16.66C3.23 16.91 3.36 17.14 3.58 17.27L11.58 21.89C11.84 22.04 12.16 22.04 12.42 21.89L20.42 17.27C20.64 17.14 20.77 16.91 20.77 16.66V7.34C20.77 7.09 20.64 6.86 20.42 6.73H20.42ZM19.92 7.71L12.19 21.1C12.14 21.19 12 21.15 12 21.05V12.28C12 12.11 11.91 11.95 11.75 11.86L4.16 7.48C4.07 7.42 4.11 7.29 4.21 7.29H19.67C19.89 7.29 20.03 7.52 19.92 7.71H19.92Z" stroke="currentColor" strokeWidth={0.3} strokeLinejoin="round" />
    </Svg>
  );
}

export function ZedIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M3.88 3.25C3.53 3.25 3.25 3.53 3.25 3.88V17.63H2V3.88C2 2.84 2.84 2 3.88 2H20.62C21.46 2 21.87 3.01 21.28 3.6L10.97 13.92H13.88V12.63H15.13V14.23C15.12 14.75 14.71 15.16 14.19 15.16H9.72L7.57 17.31H17.31V9.5H18.56V17.31C18.56 18 18 18.56 17.31 18.56H6.32L4.13 20.75H20.13C20.47 20.74 20.74 20.47 20.75 20.13V6.38H22V20.13C21.99 21.16 21.16 21.99 20.13 22H3.38C2.54 22 2.13 20.99 2.72 20.4L12.99 10.13H10.13V11.38H8.88V9.81C8.89 9.3 9.3 8.89 9.81 8.88H14.24L16.43 6.69H6.69V14.5H5.44V6.69C5.44 6 6 5.44 6.69 5.44H17.68L19.86 3.25Z" stroke="currentColor" strokeWidth={0.5} strokeLinejoin="round" />
    </Svg>
  );
}

export function GeminiIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M11.2 18.1Q12 19.93 12 22 12 19.93 12.78 18.1 13.58 16.27 14.93 14.93T18.1 12.8Q19.93 12 22 12 19.93 12 18.1 11.23C16.92 10.72 15.84 9.98 14.93 9.07 14.02 8.16 13.29 7.08 12.78 5.9Q12 4.08 12 2 12 4.08 11.2 5.9 10.43 7.72 9.07 9.07C8.16 9.98 7.08 10.72 5.9 11.23Q4.08 12 2 12 4.08 12 5.9 12.8 7.72 13.58 9.07 14.93T11.2 18.1" />
    </Svg>
  );
}

export function GooseIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M21.94 20.76L20.27 19.38C19.36 18.63 18.59 17.74 17.98 16.73 17.15 15.33 15.99 14.15 14.61 13.29L13.94 12.9C13.71 12.74 13.55 12.49 13.52 12.2 13.51 12.02 13.55 11.86 13.65 11.72 14 11.22 15.91 9.17 16.25 8.89 16.67 8.54 17.15 8.24 17.59 7.91 17.66 7.86 17.72 7.81 17.78 7.76 17.78 7.76 17.79 7.76 17.79 7.76 17.93 7.64 18.06 7.53 18.17 7.38 18.69 6.78 18.68 6.28 18.68 6.28 18.68 6.28 18.68 6.28 18.68 6.28 18.62 6.14 18.43 5.72 18.02 5.52 18.38 5.52 18.78 5.65 18.96 5.83 19.18 5.48 19.33 5.26 19.55 4.89 19.6 4.8 19.63 4.63 19.53 4.54 19.53 4.54 19.53 4.54 19.53 4.54 19.53 4.54 19.53 4.54 19.53 4.54 19.52 4.54 19.52 4.53 19.52 4.53 19.52 4.53 19.52 4.53 19.51 4.53 19.51 4.53 19.51 4.53 19.51 4.53 19.51 4.53 19.51 4.53 19.51 4.53 19.51 4.52 19.5 4.52 19.5 4.51 19.5 4.51 19.5 4.51 19.49 4.51 19.49 4.5 19.49 4.5 19.48 4.5 19.48 4.49 19.48 4.49 19.47 4.49 19.47 4.49 19.47 4.49 19.47 4.49 19.47 4.49 19.47 4.48 19.47 4.48 19.47 4.48 19.47 4.48 19.47 4.48 19.46 4.48 19.46 4.47 19.46 4.47 19.46 4.47 19.46 4.47 19.46 4.47 19.46 4.47 19.46 4.47 19.46 4.47 19.37 4.37 19.2 4.4 19.11 4.45 18.63 4.74 18.15 5.05 17.72 5.32 17.72 5.32 17.22 5.31 16.61 5.83 16.47 5.93 16.35 6.07 16.24 6.21 16.24 6.21 16.24 6.21 16.24 6.22 16.19 6.28 16.14 6.34 16.09 6.41 15.76 6.85 15.46 7.32 15.11 7.75 14.83 8.08 12.78 9.99 12.28 10.34 12.14 10.45 11.98 10.49 11.8 10.47 11.51 10.45 11.26 10.29 11.1 10.06L10.71 9.39C9.85 8.01 8.67 6.85 7.27 6.02 6.26 5.41 5.36 4.64 4.62 3.73L3.24 2.05C3.17 1.97 3.04 1.99 2.99 2.08 2.84 2.39 2.54 3.03 2.31 3.9 2.3 3.92 2.31 3.94 2.32 3.95 2.6 4.3 3.26 5.06 4.05 5.7 4.1 5.74 4.06 5.83 3.99 5.81 3.31 5.63 2.66 5.33 2.16 5.08 2.12 5.06 2.07 5.08 2.07 5.13 1.99 5.74 1.97 6.42 2.05 7.13 2.05 7.15 2.07 7.17 2.09 7.18 2.65 7.42 3.55 7.78 4.5 8 4.56 8.02 4.56 8.12 4.49 8.13 3.76 8.27 2.99 8.3 2.36 8.29 2.32 8.29 2.29 8.33 2.3 8.38 2.42 8.82 2.59 9.27 2.82 9.73 2.91 9.93 3.01 10.13 3.12 10.33 3.14 10.36 3.17 10.38 3.21 10.38 3.73 10.35 4.35 10.3 4.98 10.19 5.09 10.17 5.14 10.31 5.05 10.37 4.63 10.65 4.17 10.9 3.75 11.1 3.69 11.13 3.68 11.2 3.71 11.25 3.96 11.59 4.24 11.91 4.54 12.21 4.54 12.21 6.02 13.73 6.06 13.85 6.92 12.97 8.34 11.99 9.9 11.14 7.81 12.84 6.64 14.1 6.05 14.82L5.64 15.39C5.43 15.69 5.24 16.01 5.09 16.34 4.57 17.45 3.72 19.7 3.72 19.7 3.65 19.88 3.71 20.05 3.82 20.16 3.82 20.17 3.83 20.17 3.83 20.17 3.83 20.17 3.83 20.18 3.84 20.18 3.95 20.29 4.12 20.35 4.3 20.28 4.3 20.28 6.55 19.43 7.66 18.91 7.99 18.76 8.31 18.57 8.61 18.36L9.24 17.91C9.58 17.67 10.04 17.71 10.33 18L11.79 19.46C12.09 19.76 12.41 20.04 12.75 20.29 12.8 20.32 12.87 20.31 12.9 20.25 13.1 19.83 13.35 19.37 13.63 18.95 13.69 18.86 13.83 18.91 13.81 19.02 13.7 19.65 13.65 20.27 13.62 20.79 13.62 20.83 13.64 20.86 13.67 20.88 13.87 20.99 14.07 21.09 14.28 21.18 14.73 21.41 15.18 21.58 15.62 21.7 15.67 21.71 15.71 21.68 15.71 21.64 15.7 21.01 15.73 20.24 15.87 19.51 15.88 19.44 15.98 19.44 16 19.5 16.22 20.45 16.58 21.35 16.82 21.91 16.83 21.93 16.85 21.95 16.87 21.95 17.58 22.03 18.26 22.01 18.87 21.93 18.92 21.93 18.94 21.88 18.92 21.84 18.67 21.34 18.37 20.69 18.19 20.01 18.17 19.94 18.26 19.9 18.3 19.95 18.94 20.74 19.7 21.4 20.05 21.68 20.06 21.69 20.08 21.7 20.1 21.69 20.97 21.46 21.61 21.17 21.92 21.01 22.01 20.96 22.03 20.83 21.95 20.76L21.94 20.76Z" />
    </Svg>
  );
}

export function CrushIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M11.06 6.31L11.06 4.86 10.04 4.86 10.04 3.48 5.01 3.48 5.01 4.86 3.45 4.86 3.45 6.31 2 6.31 2 13.48 3.45 13.48 3.45 15.66 5.01 15.66 5.01 17.55 7.15 17.55 7.15 18.56 8.89 18.56 8.89 19.43 10.26 19.43 10.26 20.52 13.74 20.52 13.74 19.43 15.11 19.43 15.11 18.56 16.85 18.56 16.85 17.55 18.99 17.55 18.99 15.66 20.55 15.66 20.55 13.48 22 13.48 22 6.31 20.55 6.31 20.55 4.86 18.99 4.86 18.99 3.48 13.96 3.48 13.96 4.86 12.94 4.86 12.94 6.31 11.06 6.31ZM9.13 9.85H9.98V12.17H9.13ZM14.02 9.85H14.87V12.17H14.02ZM11.28 12.24H12.72V13.1H11.28Z" fillRule="evenodd" clipRule="evenodd" />
    </Svg>
  );
}

export function PiIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M2 2H17V12H12V17H7V22H2ZM7 7V12H12V7Z" fillRule="evenodd" clipRule="evenodd" />
      <path d="M17 12H22V22H17Z" />
    </Svg>
  );
}

export function HerdrIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M10.59 2.95C9.96 3.11 9.13 3.61 8.83 4 8.73 4.14 8.7 4.2 8.73 4.31 8.77 4.49 9.48 5.18 9.7 5.25 9.86 5.3 9.9 5.29 10.21 5.14 11.05 4.71 11.95 4.79 12.54 5.35 13.28 6.02 13.28 7.21 12.54 7.85 12.02 8.32 11.18 8.31 10.65 7.84L10.42 7.65 10.37 7.79C10.29 7.99 10.3 8.39 10.39 8.59 10.68 9.3 11.69 9.68 12.61 9.45 14.37 9 15.35 7.02 14.72 5.19 14.54 4.68 14.32 4.34 13.86 3.88 13.51 3.53 13.37 3.42 12.98 3.23 12.72 3.11 12.35 2.97 12.16 2.93 11.69 2.83 11.03 2.83 10.59 2.95ZM7.59 3.02C7.03 3.18 6.51 3.55 6.26 4 6.17 4.14 6.11 4.26 6.11 4.28 6.11 4.3 6.21 4.28 6.33 4.22 6.65 4.09 7.41 3.89 7.77 3.85 8.09 3.82 8.09 3.82 8.44 3.44 8.64 3.24 8.79 3.07 8.78 3.06 8.77 3.05 8.68 3.02 8.58 2.99 8.31 2.93 7.89 2.94 7.59 3.02ZM7.74 4.53C6.96 4.64 5.82 5.13 5 5.71 3.53 6.74 2.13 8.65 2.01 9.77 1.95 10.35 2.2 11 2.62 11.33 3.09 11.7 3.49 11.81 4.71 11.9 5.25 11.94 5.81 12 5.96 12.04 6.57 12.21 7.08 12.61 7.29 13.08 7.34 13.19 7.41 13.47 7.44 13.7 7.54 14.53 7.76 15.03 8.25 15.53 8.42 15.71 8.56 15.85 8.56 15.86 8.56 15.87 8.51 15.99 8.45 16.14 8.31 16.51 8.27 17.41 8.38 17.86 8.59 18.69 9.16 19.42 9.91 19.81 10.13 19.92 10.39 20.03 10.5 20.06 10.61 20.09 10.72 20.13 10.75 20.15 10.77 20.17 10.82 20.38 10.86 20.62 10.89 20.86 10.93 21.07 10.94 21.1 10.96 21.13 12.98 21.14 16.49 21.14L22 21.14 22 13.38 22 5.6 21.73 5.69C21.32 5.84 21.03 6.03 20.59 6.45L20.19 6.83 19.92 6.59C19.38 6.09 18.78 5.85 18 5.81 17.45 5.78 17.03 5.86 16.54 6.07L16.25 6.2 16.12 6.04C15.94 5.79 15.53 5.38 15.5 5.41 15.48 5.43 15.5 5.58 15.53 5.74 15.61 6.18 15.57 7.05 15.43 7.49 14.92 9.09 13.58 10.16 12.05 10.16 11.26 10.16 10.71 9.96 10.22 9.49 10.04 9.31 9.9 9.12 9.81 8.92 9.42 8.07 9.77 6.92 10.42 6.92 10.63 6.92 10.75 6.99 10.99 7.24 11.35 7.63 11.81 7.65 12.16 7.29 12.45 6.98 12.51 6.57 12.32 6.16 12.11 5.71 11.73 5.52 11.15 5.56 10.91 5.58 10.73 5.63 10.51 5.74 10.07 5.96 9.91 5.99 9.65 5.94 9.19 5.84 8.36 5.14 8.16 4.69 8.11 4.57 8.06 4.47 8.06 4.47 8.05 4.48 7.91 4.5 7.74 4.53ZM6.48 7C7.05 7.44 7.11 7.5 7.13 7.65 7.14 7.74 7.12 7.84 7.08 7.89 7.05 7.93 6.75 8.16 6.41 8.4 5.9 8.76 5.77 8.83 5.67 8.81 5.5 8.77 5.42 8.64 5.43 8.45 5.45 8.29 5.49 8.24 5.84 8 6.05 7.84 6.23 7.7 6.24 7.67 6.25 7.65 6.09 7.52 5.9 7.39 5.71 7.25 5.53 7.11 5.49 7.08 5.4 6.98 5.41 6.72 5.51 6.62 5.66 6.45 5.81 6.5 6.48 7ZM9.07 7.44C9.18 7.55 9.21 7.69 9.14 7.84L9.08 7.98 8.38 7.99C7.75 8 7.69 8 7.61 7.91 7.5 7.78 7.49 7.58 7.6 7.46 7.68 7.37 7.76 7.36 8.35 7.36 8.86 7.36 9.01 7.38 9.07 7.44Z" />
    </Svg>
  );
}

export function PaseoIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M16.48 19.37C16.72 19.19 16.93 19.03 17.1 18.88 17.28 18.74 17.43 18.6 17.58 18.47 17.72 18.34 17.86 18.21 18 18.08 18.14 17.96 18.28 17.82 18.42 17.68 18.56 17.54 18.71 17.4 18.86 17.25 19.01 17.1 19.16 16.94 19.31 16.78 19.46 16.62 19.61 16.45 19.76 16.28 19.91 16.12 20.06 15.94 20.21 15.77 20.36 15.59 20.5 15.41 20.64 15.24 20.78 15.06 20.92 14.87 21.04 14.69 21.17 14.51 21.29 14.32 21.39 14.13 21.5 13.94 21.59 13.75 21.67 13.54 21.74 13.34 21.8 13.13 21.83 12.91 21.86 12.69 21.86 12.47 21.83 12.25 21.8 12.03 21.73 11.82 21.63 11.62 21.52 11.43 21.38 11.26 21.21 11.13 21.04 11 20.85 10.92 20.64 10.88 20.43 10.85 20.22 10.86 20.01 10.91 19.8 10.96 19.61 11.05 19.42 11.16 19.24 11.28 19.07 11.42 18.9 11.57 18.73 11.71 18.57 11.86 18.41 12.02 18.26 12.17 18.1 12.33 17.95 12.49 17.8 12.65 17.65 12.81 17.51 12.98 17.36 13.14 17.22 13.3 17.07 13.47 16.93 13.63 16.79 13.8 16.65 13.96 16.51 14.13 16.37 14.29 16.23 14.46 16.09 14.63 15.96 14.79 15.82 14.96 15.68 15.13 15.55 15.29 15.41 15.46 15.28 15.63 15.14 15.79 15 15.96 14.87 16.13 14.73 16.3 14.6 16.46 14.46 16.63 14.32 16.8 14.19 16.97 14.05 17.14 13.91 17.31 13.78 17.48 13.64 17.65 13.5 17.82 13.36 17.99 13.22 18.16 13.07 18.33 12.93 18.5 12.78 18.67 12.64 18.84 12.49 19.01 12.34 19.18 12.19 19.35 12.03 19.51 11.88 19.68 11.72 19.84 11.56 20 11.39 20.16 11.23 20.31 11.06 20.46 10.88 20.6 10.71 20.74 10.53 20.88 10.35 21.01 10.17 21.13 9.98 21.24 9.79 21.35 9.6 21.45 9.4 21.54 9.2 21.63 9.01 21.71 8.8 21.77 8.6 21.83 8.4 21.89 8.19 21.92 7.98 21.96 7.77 21.98 7.56 21.99 7.36 22 7.15 22 6.94 21.98 6.73 21.96 6.52 21.93 6.32 21.89 6.11 21.84 5.91 21.78 5.71 21.71 5.51 21.63 5.31 21.55 5.12 21.45 4.93 21.35 4.75 21.23 4.57 21.11 4.39 20.99 4.22 20.85 4.06 20.7 3.9 20.56 3.74 20.4 3.6 20.24 3.46 20.07 3.32 19.9 3.19 19.71 3.07 19.53 2.95 19.34 2.85 19.15 2.75 18.95 2.65 18.75 2.57 18.54 2.49 18.33 2.42 18.12 2.36 17.91 2.3 17.69 2.26 17.48 2.22 17.26 2.19 17.04 2.16 16.82 2.15 16.6 2.14 16.38 2.15 16.17 2.16 15.95 2.17 15.73 2.2 15.52 2.24 15.31 2.27 15.1 2.32 14.89 2.38 14.69 2.45 14.48 2.52 14.28 2.6 14.09 2.69 13.9 2.79 13.71 2.89 13.53 3 13.35 3.12 13.18 3.25 13.02 3.38 12.85 3.52 12.7 3.68 12.55 3.83 12.4 3.99 12.26 4.17 12.14 4.34 12.01 4.53 11.89 4.72 11.79 4.92 11.68 5.12 11.59 5.33 11.51 5.54 11.44 5.76 11.37 5.98 11.33 6.21 11.29 6.43 11.26 6.66 11.25 6.89 11.24 7.12 11.25 7.34 11.28 7.57 11.31 7.79 11.35 8.01 11.41 8.22 11.47 8.43 11.54 8.63 11.63 8.84 11.71 9.03 11.82 9.22 11.93 9.4 12.05 9.57 12.18 9.73 12.32 9.89 12.47 10.03 12.63 10.15 12.81 10.27 12.99 10.37 13.19 10.44 13.39 10.51 13.6 10.56 13.82 10.57 14.04 10.58 14.26 10.56 14.48 10.51 14.69 10.46 14.91 10.37 15.11 10.26 15.3 10.14 15.48 9.99 15.65 9.82 15.78 9.65 15.91 9.46 16 9.25 16.06 9.05 16.12 8.83 16.14 8.62 16.12 8.41 16.1 8.19 16.04 7.99 15.95 7.79 15.87 7.6 15.75 7.43 15.62 7.26 15.48 7.1 15.33 6.96 15.16 6.81 15 6.68 14.83 6.56 14.66 6.44 14.49 6.33 14.32 6.22 14.14 6.11 13.96 6 13.78 5.89 13.6 5.79 13.42 5.68 13.24 5.58 13.05 5.48 12.86 5.38 12.67 5.28 12.47 5.18 12.28 5.08 12.08 4.99 11.87 4.9 11.67 4.81 11.46 4.73 11.25 4.64 11.04 4.57 10.83 4.49 10.61 4.42 10.4 4.35 10.18 4.28 9.96 4.22 9.74 4.16 9.51 4.11 9.29 4.06 9.06 4.01 8.83 3.97 8.6 3.93 8.37 3.9 8.14 3.87 7.91 3.85 7.68 3.83 7.45 3.82 7.22 3.81 6.99 3.81 6.76 3.82 6.53 3.83 6.3 3.85 6.07 3.88 5.85 3.9 5.63 3.94 5.41 3.99 5.19 4.04 4.98 4.1 4.77 4.17 4.57 4.24 4.37 4.33 4.17 4.42 3.99 4.52 3.8 4.62 3.63 4.74 3.46 4.86 3.3 4.98 3.15 5.12 3.01 5.26 2.87 5.41 2.74 5.57 2.63 5.73 2.52 5.9 2.42 6.07 2.33 6.25 2.25 6.43 2.18 6.62 2.13 6.81 2.08 7.01 2.04 7.21 2.02 7.41 2 7.61 2 7.82 2 8.03 2.01 8.24 2.04 8.45 2.07 8.66 2.11 8.87 2.16 9.08 2.22 9.29 2.28 9.5 2.35 9.7 2.44 9.91 2.52 10.12 2.62 10.32 2.72 10.52 2.82 10.72 2.93 10.92 3.05 11.11 3.17 11.31 3.3 11.5 3.43 11.68 3.57 11.87 3.7 12.05 3.85 12.23 3.99 12.41 4.14 12.58 4.29 12.75 4.45 12.92 4.61 13.08 4.77 13.24 4.93 13.4 5.09 13.55 5.26 13.71 5.43 13.86 5.6 14 5.77 14.14 5.95 14.28 6.12 14.41 6.3 14.55 6.48 14.67 6.67 14.8 6.85 14.92 7.04 15.03 7.23 15.14 7.42 15.25 7.61 15.36 7.8 15.45 8 15.55 8.2 15.64 8.39 15.72 8.6 15.81 8.8 15.88 9 15.95 9.21 16.02 9.42 16.08 9.62 16.13 9.83 16.18 10.04 16.22 10.26 16.26 10.47 16.29 10.68 16.32 10.9 16.33 11.11 16.35 11.33 16.36 11.54 16.36 11.76 16.36 11.97 16.35 12.19 16.33 12.4 16.31 12.61 16.28 12.83 16.24 13.04 16.21 13.25 16.16 13.45 16.1 13.66 16.05 13.86 15.99 14.06 15.91 14.26 15.84 14.46 15.76 14.65 15.68 14.84 15.59 15.03 15.49 15.21 15.39 15.4 15.28 15.58 15.16 15.76 15.02 15.95 14.88 16.14 14.71 16.35 14.55 16.53 14.4 16.72 14.26 16.88 14.17 16.98" />
    </Svg>
  );
}

export function T3CodeIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M5.8 17.83V8.2H2V5.97H12.34V8.2H8.54V17.83H5.8ZM17.08 18.03C16.26 18.03 15.44 17.93 14.63 17.71 13.81 17.49 13.12 17.17 12.56 16.76L13.63 14.66C14.08 14.99 14.6 15.25 15.2 15.44 15.8 15.63 16.41 15.73 17.02 15.73 17.71 15.73 18.25 15.59 18.64 15.32 19.04 15.05 19.24 14.68 19.24 14.2 19.24 13.75 19.06 13.4 18.71 13.14 18.36 12.88 17.8 12.75 17.02 12.75H15.76V10.93L19.07 7.19 19.37 8.17H13.15V5.97H21.46V7.75L18.17 11.49 16.78 10.69H17.58C19.03 10.69 20.14 11.02 20.88 11.68 21.63 12.33 22 13.18 22 14.2 22 14.87 21.82 15.5 21.47 16.09 21.12 16.66 20.59 17.13 19.86 17.49 19.14 17.85 18.21 18.03 17.08 18.03Z" />
    </Svg>
  );
}

export function GenericAgentIcon(props: IconProps) {
  return (
    <Svg {...props}>
      <path d="M5 3.5h14A1.5 1.5 0 0 1 20.5 5v14a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 19V5A1.5 1.5 0 0 1 5 3.5z" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
      <path d="M7.5 9.5l3 2.5-3 2.5" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
      <path d="M12.5 15h4" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
    </Svg>
  );
}

export const BRAND_ICONS: Record<BrandIconId, (props: IconProps) => ReactElement> = {
  agy: AgyIcon,
  claude: ClaudeIcon,
  codex: CodexIcon,
  opencode: OpenCodeIcon,
  cursor: CursorIcon,
  zed: ZedIcon,
  gemini: GeminiIcon,
  goose: GooseIcon,
  crush: CrushIcon,
  pi: PiIcon,
  herdr: HerdrIcon,
  paseo: PaseoIcon,
  t3code: T3CodeIcon,
  generic: GenericAgentIcon,
};

/** Lower-case, hyphenated lookup key: `"Claude Code"` and `"claude_code"` both read `claude-code`. */
export function brandKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/[\s_]+/g, '-');
}

const ALIAS_INDEX: Map<string, BrandIconId> = new Map(
  (Object.values(BRAND_ICON_META) as BrandIconMeta[]).flatMap((meta) =>
    [meta.id, meta.label, ...meta.aliases].map((alias) => [brandKey(alias), meta.id] as const),
  ),
);

/**
 * Resolves a harness or host name (`"Antigravity"`, `"claude-code"`, `"T3 Code"`) to an icon id.
 * Falls back to the first word (`"Cursor / Grok Build"` reads Cursor), then to `generic`.
 */
export function resolveBrandIconId(name: string | null | undefined): BrandIconId {
  if (!name) return 'generic';
  const key = brandKey(name);
  const firstWord = key.split(/[^a-z0-9]+/).find(Boolean) ?? '';
  return ALIAS_INDEX.get(key) ?? ALIAS_INDEX.get(firstWord) ?? 'generic';
}

/** The display label for a known machine id (`"claude-code"` reads `"Claude Code"`), else the name. */
export function brandLabel(name: string): string {
  const id = ALIAS_INDEX.get(brandKey(name));
  return id && id !== 'generic' ? BRAND_ICON_META[id].label : name.trim();
}

export function BrandIcon({ name, ...props }: IconProps & { name: string | null | undefined }) {
  const Icon = BRAND_ICONS[resolveBrandIconId(name)] ?? GenericAgentIcon;
  return <Icon {...props} />;
}
