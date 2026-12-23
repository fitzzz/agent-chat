import { Link, router } from '@inertiajs/react';
import { Fragment, useEffect, useState } from 'react';
import {
  ACTION_POLICY_DESCRIPTIONS,
  ACTION_POLICY_LABELS,
  ACTION_POLICY_ORDER,
  MODE_DESCRIPTIONS,
  MODE_LABELS,
  MODE_ORDER,
  RECOMMENDED_MODE,
  formatRelativeTime,
  trafficLabel,
} from '../shared';
import type {
  ActionPolicy,
  AnsweringMode,
  InactiveSessionDto,
  ManagedSessionDto,
  SessionPeerDto,
  SessionWebMetaDto,
} from '../types/contracts';
import { BrandIcon, brandLabel } from './BrandIcons';
import {
  CheckIcon,
  ChevronRightIcon,
  CloseIcon,
  LaptopNodeIcon,
  TerminalComputerIcon,
} from './Icons';

function pluralSessions(count: number): string {
  return count === 1 ? '1 shared session' : `${count} shared sessions`;
}

// The wire label reads the same on both ends of a connected tunnel, relative to the viewer.
function edgeLabel(
  sent: number,
  received: number,
  activeGrants: number,
  hasPeers: boolean,
  grantee: boolean,
): string {
  if (activeGrants === 0 && !hasPeers) return grantee ? 'Disconnected' : 'Link sent';
  if (sent > 0 || received > 0) return trafficLabel(sent, received);
  return 'Connected';
}

function onlineLabel(online: boolean): string {
  return online ? 'Online' : 'Offline';
}

// Your own other computer reads as "On office-pc"; a teammate reads as their name.
function peerLabel(peer: SessionPeerDto): string {
  if (peer.own_device && peer.device_name) return `On ${peer.device_name}`;
  return peer.display_name;
}

function isGrantee(session: ManagedSessionDto): boolean {
  return session.role === 'grantee';
}

/** `"Antigravity in Herdr"` reads harness `Antigravity` + host `Herdr`; `"Codex"` has no host. */
export function parseRunsIn(raw: string | null | undefined): { harness: string; host: string | null } {
  const text = (raw ?? '').trim();
  const match = /^(.+?)\s+in\s+(.+)$/i.exec(text);
  if (match?.[1] && match[2]) return { harness: match[1].trim(), host: match[2].trim() };
  return { harness: text, host: null };
}

/** `[harness icon] Harness in [host icon] Host`, each name with its brand mark directly to its left. */
function RunsIn({ value }: { value: string | null | undefined }) {
  const { harness, host } = parseRunsIn(value);
  if (!harness) return null;
  return (
    <span className="runs-in">
      <span className="runs-in-part">
        <BrandIcon name={harness} size={14} />
        <span>{brandLabel(harness)}</span>
      </span>
      {host && (
        <span className="runs-in-part">
          <span className="runs-in-sep">in</span>
          <BrandIcon name={host} size={14} />
          <span>{brandLabel(host)}</span>
        </span>
      )}
    </span>
  );
}

/** Splits `"a · b"` into unbreakable parts so a narrow column wraps at the dot, never mid-word. */
function DotParts({ text }: { text: string }) {
  const parts = text.split(' \u00B7 ');
  return (
    <>
      {parts.map((part, index) => (
        <Fragment key={`${index}:${part}`}>
          {index > 0 && ' '}
          <span className="dot-part">
            {part}
            {index < parts.length - 1 && <span className="dot-sep">{'\u00A0\u00B7'}</span>}
          </span>
        </Fragment>
      ))}
    </>
  );
}

/** The wire pill; in a narrow middle column (container query) it stacks `sent` over `received`. */
function EdgeLabel({ text }: { text: string }) {
  return (
    <span className="edge-label tabular">
      <DotParts text={text} />
    </span>
  );
}

function sameTitle(a: string | null | undefined, b: string | null | undefined): boolean {
  return (a ?? '').trim().toLowerCase() === (b ?? '').trim().toLowerCase();
}

/** True when a session renders as a multi-member group fan-out block (ICR GROUP-CHAT-001). */
function isGroupBlock(meta: SessionWebMetaDto | undefined, peers: SessionPeerDto[]): boolean {
  return Boolean(meta?.group && peers.length >= 2);
}

function countDistinctMembers(peers: SessionPeerDto[]): number {
  const others = new Set(peers.filter((peer) => !peer.own_device).map((peer) => peer.participant));
  return others.size + 1;
}

type DrawerRoomBucket = {
  roomSessionId: string;
  title: string;
  isHost: boolean;
  peers: SessionPeerDto[];
  memberCount: number;
};

function partitionDrawerPeers(
  session: ManagedSessionDto,
  meta: SessionWebMetaDto,
): { rooms: DrawerRoomBucket[]; directPeers: SessionPeerDto[] } {
  const roomsById = new Map<string, DrawerRoomBucket>();
  const directPeers: SessionPeerDto[] = [];

  for (const peer of meta.peers) {
    const roomId = peer.room_session_id ?? (peer.role != null ? session.id : null);
    if (!roomId) {
      directPeers.push(peer);
      continue;
    }
    let bucket = roomsById.get(roomId);
    if (!bucket) {
      const isHost = roomId === session.id && !isGrantee(session);
      bucket = {
        roomSessionId: roomId,
        title: peer.room_title ?? (isHost ? session.title : 'Group chat'),
        isHost,
        peers: [],
        memberCount: 1,
      };
      roomsById.set(roomId, bucket);
    }
    bucket.peers.push(peer);
  }

  // If this session itself hosts a group chat with 0 joined members yet, include its empty room.
  if (meta.group && !isGrantee(session) && !roomsById.has(session.id)) {
    roomsById.set(session.id, {
      roomSessionId: session.id,
      title: session.title,
      isHost: true,
      peers: [],
      memberCount: 1,
    });
  }

  const rooms = Array.from(roomsById.values());
  // Keep the session's own hosted room first if present.
  rooms.sort((a, b) => Number(b.isHost) - Number(a.isHost));
  for (const room of rooms) {
    room.memberCount = countDistinctMembers(room.peers);
  }
  return { rooms, directPeers };
}

/** The recipient a row is drawn to (and grouped by): mirrors `dashboard::map_recipient`. */
function recipientKey(
  session: ManagedSessionDto,
  primary: SessionPeerDto | undefined,
  isGroup: boolean,
): string {
  if (isGroup) return `group:${session.id}`;
  if (!primary) return `session:${session.id}`;
  if (!primary.own_device) return `participant:${primary.participant}`;
  return `device:${primary.participant}:${primary.device_name}`;
}

type MapRow = {
  session: ManagedSessionDto;
  peers: SessionPeerDto[];
  primary: SessionPeerDto | undefined;
  sent: number;
  received: number;
  needsYou: number;
  waiting: boolean;
  key: string;
  deviceOnline: boolean;
  isGroup: boolean;
  memberCount: number;
  visiblePeers: SessionPeerDto[];
  overflowCount: number;
  gridSpan: number;
};

type PlacedMapRow = MapRow & { gridStart: number };

type RecipientGroup = {
  key: string;
  gridStart: number;
  totalSpan: number;
  rows: PlacedMapRow[];
};

/** All rows hosted on one of your own computers, drawn under one left node and bracket. */
type DeviceGroup = {
  key: string;
  name: string;
  online: boolean;
  gridStart: number;
  totalSpan: number;
  rows: PlacedMapRow[];
  recipients: RecipientGroup[];
};

function pendingSettingsCount(session: ManagedSessionDto): number {
  return (
    Number(Boolean(session.pending_widening_request)) +
    Number(Boolean(session.pending_action_policy_request))
  );
}

function buildRows(
  sessions: ManagedSessionDto[],
  sessionMeta: Record<string, SessionWebMetaDto | undefined>,
): MapRow[] {
  return sessions.map((session) => {
    const meta = sessionMeta[session.id];
    const peers = meta?.peers ?? [];
    // The server lists host/teammates first; keep the same rule if an older payload does not.
    const primary = peers.find((p) => !p.own_device) ?? peers[0];
    const isGroup = isGroupBlock(meta, peers);
    const visiblePeers = isGroup ? (peers.length <= 4 ? peers : peers.slice(0, 3)) : [];
    const overflowCount = isGroup && peers.length > 4 ? peers.length - 3 : 0;
    const gridSpan = isGroup ? visiblePeers.length + (overflowCount > 0 ? 1 : 0) : 1;
    const memberCount = isGroup ? meta?.member_count || countDistinctMembers(peers) : 0;
    return {
      session,
      peers,
      primary,
      sent: meta?.sent_count ?? 0,
      received: meta?.received_count ?? 0,
      needsYou: meta?.needs_you_count ?? pendingSettingsCount(session),
      waiting: session.active_grants === 0 && peers.length === 0,
      key: recipientKey(session, primary, isGroup),
      deviceOnline: meta?.device_online ?? false,
      isGroup,
      memberCount,
      visiblePeers,
      overflowCount,
      gridSpan,
    };
  });
}

// `order_for_map` keeps each of your computers' rows contiguous, and within it every recipient's
// rows, so consecutive rows form the left (per computer) and right (per recipient) groups.
// Group chats occupy `gridSpan` rows (`2..=4`) inside the same shared 4-column grid.
function groupRows(rows: MapRow[]): DeviceGroup[] {
  const devices: DeviceGroup[] = [];
  let cursor = 2; // Grid row 1 holds column headers.
  rows.forEach((row) => {
    const placed: PlacedMapRow = { ...row, gridStart: cursor };
    cursor += row.gridSpan;
    let device = devices[devices.length - 1];
    if (!device || device.key !== row.session.device_id) {
      device = {
        key: row.session.device_id,
        name: row.session.device_name,
        online: row.deviceOnline,
        gridStart: placed.gridStart,
        totalSpan: 0,
        rows: [],
        recipients: [],
      };
      devices.push(device);
    }
    device.rows.push(placed);
    device.totalSpan += row.gridSpan;
    const last = device.recipients[device.recipients.length - 1];
    if (last && last.key === `${device.key}|${row.key}`) {
      last.rows.push(placed);
      last.totalSpan += row.gridSpan;
    } else {
      device.recipients.push({
        key: `${device.key}|${row.key}`,
        gridStart: placed.gridStart,
        totalSpan: row.gridSpan,
        rows: [placed],
      });
    }
  });
  return devices;
}

/** Marks a row's place in a bracketed group (`<prefix>-first` / `-last` / `in-<prefix>`). */
function bracketClasses(prefix: string, offset: number, span: number): string[] {
  if (span < 2) return [];
  return [
    `in-${prefix}`,
    offset === 0 ? `${prefix}-first` : '',
    offset === span - 1 ? `${prefix}-last` : '',
  ];
}

function recipientText(group: RecipientGroup): { name: string; sub: string; muted: boolean } {
  const first = group.rows[0];
  if (!first) return { name: '', sub: '', muted: true };
  const peer = first.primary;
  if (peer) {
    const online = group.rows.some((row) => row.primary?.online) ? 'Online' : 'Offline';
    if (peer.own_device) {
      return { name: peer.display_name, sub: `${peer.device_name || 'Other computer'} · ${online}`, muted: false };
    }
    return { name: peer.display_name, sub: online, muted: false };
  }
  if (!first.waiting) {
    const n = first.session.active_grants;
    return { name: `${n} ${n === 1 ? 'person' : 'people'}`, sub: 'Joined', muted: false };
  }
  if (isGrantee(first.session)) {
    return { name: 'Disconnected', sub: 'No active connection', muted: true };
  }
  return { name: 'Waiting to join', sub: 'Invite pending', muted: true };
}

function TheirSession({ row }: { row: MapRow }) {
  const { primary, peers, session } = row;
  if (row.waiting) {
    if (isGrantee(session)) {
      return (
        <>
          <span className="session-card-title placeholder">Session disconnected</span>
          <span className="session-card-note">The remote session is no longer connected</span>
        </>
      );
    }
    return (
      <>
        <span className="session-card-title placeholder">Waiting for teammate to join</span>
        <span className="session-card-note">Their session appears here once they connect</span>
      </>
    );
  }
  if (!primary || (!primary.session_title && !primary.session_runs_in)) {
    return (
      <>
        <span className="session-card-title placeholder">Session not paired yet</span>
        <span className="session-card-note">
          {primary?.device_name ? `Joined on ${primary.device_name}` : 'Joined, waiting for their agent'}
        </span>
      </>
    );
  }
  const showTitle = primary.session_title && !sameTitle(primary.session_title, session.title);
  return (
    <>
      {showTitle && <span className="session-card-title">{primary.session_title}</span>}
      <RunsIn value={primary.session_runs_in} />
      {peers.length > 1 && (
        <span className="more-peers tabular">+{peers.length - 1} more</span>
      )}
    </>
  );
}

function GroupPeerSessionCard({
  peer,
  sessionTitle,
}: {
  peer: SessionPeerDto;
  sessionTitle: string;
}) {
  const isHost = peer.role === 'host';
  if (!peer.session_title && !peer.session_runs_in) {
    return (
      <>
        {isHost && <span className="pill group-role-pill">Host</span>}
        <span className="session-card-title placeholder">Session not paired yet</span>
        <span className="session-card-note">
          {peer.device_name ? `Joined on ${peer.device_name}` : 'Joined, waiting for their agent'}
        </span>
      </>
    );
  }
  const showTitle = peer.session_title && !sameTitle(peer.session_title, sessionTitle);
  return (
    <>
      {(showTitle || isHost) && (
        <span className="group-peer-card-head">
          {showTitle && <span className="session-card-title">{peer.session_title}</span>}
          {isHost && <span className="pill group-role-pill">Host</span>}
        </span>
      )}
      <RunsIn value={peer.session_runs_in} />
    </>
  );
}

function InactiveSessionsSection({
  sessions,
  open,
  onToggle,
}: {
  sessions: InactiveSessionDto[];
  open: boolean;
  onToggle: () => void;
}) {
  if (sessions.length === 0) return null;
  return (
    <section className="inactive-section" aria-label="Inactive shared sessions">
      <button
        type="button"
        className={`inactive-toggle${open ? ' open' : ''}`}
        aria-expanded={open}
        aria-controls="inactive-sessions-list"
        onClick={onToggle}
      >
        <span className="inactive-toggle-left">
          <ChevronRightIcon size={12} className="inactive-chevron" />
          <span className="inactive-toggle-label tabular">
            Inactive sessions ({sessions.length})
          </span>
        </span>
        <span className="inactive-toggle-hint">{open ? 'Hide' : 'Show'}</span>
      </button>

      {open && (
        <div id="inactive-sessions-list" className="inactive-table-wrap">
          <table className="inactive-table">
            <thead>
              <tr>
                <th scope="col">Session</th>
                <th scope="col">Your agent</th>
                <th scope="col">Connected to</th>
                <th scope="col" className="inactive-th-right">Activity</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((session) => {
                const isMultiPeer = session.peers.length >= 2;
                const primary =
                  session.peers.find((peer) => !peer.own_device) ?? session.peers[0];
                const shownPeers = isMultiPeer ? session.peers.slice(0, 3) : [];
                const extraPeers = isMultiPeer ? Math.max(0, session.peers.length - 3) : 0;
                const peerTitle = primary ? peerLabel(primary) : null;
                const peerDeviceSub =
                  primary && !primary.own_device && primary.device_name
                    ? primary.device_name
                    : null;
                return (
                  <tr key={session.id}>
                    <td className="inactive-td-session" data-label="Session">
                      <span className="inactive-title">{session.title}</span>
                    </td>

                    <td className="inactive-td-agent" data-label="Your agent">
                      <span className="inactive-inline">
                        <RunsIn value={session.runs_in} />
                        {session.device_name && (
                          <>
                            {session.runs_in.trim() && (
                              <span className="inactive-dot" aria-hidden="true">{'\u00B7'}</span>
                            )}
                            <span className="inactive-meta-text">{session.device_name}</span>
                          </>
                        )}
                      </span>
                    </td>

                    <td className="inactive-td-peer" data-label="Connected to">
                      {isMultiPeer ? (
                        <span className="inactive-inline">
                          <span className="inactive-peer-name">
                            {shownPeers.map((peer) => peerLabel(peer)).join(' \u00B7 ')}
                          </span>
                          {extraPeers > 0 && (
                            <span className="more-peers tabular">+{extraPeers}</span>
                          )}
                        </span>
                      ) : primary && peerTitle ? (
                        <span className="inactive-inline">
                          <span className="inactive-peer-name">{peerTitle}</span>
                          {primary.session_runs_in && (
                            <>
                              <span className="inactive-dot" aria-hidden="true">{'\u00B7'}</span>
                              <RunsIn value={primary.session_runs_in} />
                            </>
                          )}
                          {peerDeviceSub && (
                            <>
                              <span className="inactive-dot" aria-hidden="true">{'\u00B7'}</span>
                              <span className="inactive-meta-text">{peerDeviceSub}</span>
                            </>
                          )}
                        </span>
                      ) : (
                        <span className="inactive-meta-text">No peer joined</span>
                      )}
                    </td>

                    <td className="inactive-td-activity" data-label="Activity">
                      <span
                        className="inactive-activity tabular"
                        title={new Date(session.stopped_at).toLocaleString()}
                      >
                        <span className="inactive-traffic">
                          {trafficLabel(session.sent_count, session.received_count)}
                        </span>
                        <span className="inactive-dot" aria-hidden="true">{'\u00B7'}</span>
                        <span className="inactive-closed">
                          {formatRelativeTime(session.stopped_at)}
                        </span>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function SharedSessionsMap({
  ownerName,
  sessions,
  sessionMeta,
  inactiveSessions = [],
}: {
  ownerName: string;
  sessions: ManagedSessionDto[];
  sessionMeta: Record<string, SessionWebMetaDto | undefined>;
  inactiveSessions?: InactiveSessionDto[];
}) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inactiveOpen, setInactiveOpen] = useState(false);
  const selectedSession = sessions.find((s) => s.id === selectedId) ?? null;
  const selectedMeta = selectedSession ? sessionMeta[selectedSession.id] : undefined;
  const selectedPendingSettings = selectedSession ? pendingSettingsCount(selectedSession) : 0;
  const selectedPendingHolds = selectedSession
    ? Math.max(0, (selectedMeta?.needs_you_count ?? 0) - selectedPendingSettings)
    : 0;
  const selectedIsGroup = Boolean(selectedMeta?.group);
  const selectedPartition =
    selectedSession && selectedMeta
      ? partitionDrawerPeers(selectedSession, selectedMeta)
      : { rooms: [], directPeers: [] };
  const selectedHostCount = selectedMeta
    ? selectedMeta.peers.filter((peer) => peer.role === 'host').length
    : 0;
  const selectedIsMultiRoomGuest = Boolean(
    selectedSession &&
      isGrantee(selectedSession) &&
      (selectedSession.active_grants > 1 || selectedHostCount > 1),
  );

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setSelectedId(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const chooseMode = (session: ManagedSessionDto, mode: AnsweringMode) => {
    router.post(`/sessions/${session.id}/mode`, { mode }, { preserveScroll: true });
  };

  const chooseActionPolicy = (session: ManagedSessionDto, policy: ActionPolicy | 'default') => {
    router.post(
      `/sessions/${session.id}/action-policy`,
      { action_policy: policy },
      { preserveScroll: true },
    );
  };

  const stopSharing = (session: ManagedSessionDto) => {
    router.post(
      `/sessions/${session.id}/stop`,
      {},
      {
        preserveScroll: true,
        onSuccess: () => setSelectedId(null),
      },
    );
  };

  const removeMember = (session: ManagedSessionDto, peer: SessionPeerDto) => {
    const payload: Record<string, string> = {};
    if (peer.device_id) {
      payload.device = peer.device_id;
    }
    if (peer.session_id) {
      payload.session = peer.session_id;
    }
    router.post(
      `/sessions/${session.id}/members/${peer.participant}/remove`,
      payload,
      { preserveScroll: true },
    );
  };

  if (sessions.length === 0) {
    return (
      <div className="shared-map">
        <div className="empty-state">
          <p className="empty-state-title">
            {inactiveSessions.length > 0 ? 'No active shared sessions' : 'No shared sessions yet'}
          </p>
          <p className="muted">
            Ask your agent in any terminal to share its current session with someone. It will appear here once shared.
          </p>
        </div>

        <InactiveSessionsSection
          sessions={inactiveSessions}
          open={inactiveOpen}
          onToggle={() => setInactiveOpen((prev) => !prev)}
        />
      </div>
    );
  }

  const rows = buildRows(sessions, sessionMeta);
  const devices = groupRows(rows);

  return (
    <div className="shared-map">
      <div className="sessions-meta-bar">
        <span className="micro tabular">{pluralSessions(sessions.length)}</span>
      </div>

      <section className="map-canvas" aria-label="Shared sessions map">
        {/* One shared grid (rows are column subgrids) so both cards, every wire, and both trunks
            sit on the same column lines. Each of your computers merges its rows through one left
            bracket into one owner node, and each recipient its rows through one right bracket. */}
        <div className="map-grid">
          <span className="micro map-col-head col-agent" aria-hidden="true">Your agent</span>
          <span className="micro map-col-head col-yours" aria-hidden="true">Your session</span>
          <span className="micro map-col-head col-theirs" aria-hidden="true">Their session</span>
          <span className="micro map-col-head col-peer" aria-hidden="true">Connected to</span>

          {devices.map((device) => {
            const deviceName = device.name || 'This computer';
            let deviceSessionOffset = 0;
            return (
              <div key={device.key} className="map-device">
                <div
                  className="owner-node"
                  style={{ gridRow: `${device.gridStart} / span ${device.totalSpan}` }}
                >
                  <TerminalComputerIcon size={40} />
                  <span className="owner-node-text">
                    <span className="node-name">{ownerName}</span>
                    <span className="node-sub owner-device" title={deviceName}>{deviceName}</span>
                    <span className="node-sub">{onlineLabel(device.online)}</span>
                  </span>
                </div>

                {device.recipients.map((group) => {
                  const firstRow = group.rows[0];
                  if (firstRow?.isGroup) {
                    const row = firstRow;
                    const { session } = row;
                    const sessionIndex = deviceSessionOffset;
                    deviceSessionOffset += 1;
                    const deviceBracket = bracketClasses('device', sessionIndex, device.rows.length);
                    const rowSpanStyle = { gridRow: `${row.gridStart} / span ${row.gridSpan}` };
                    return (
                      <div key={group.key} className="map-group map-group-chat">
                        <div
                          className={['wire-left', 'group-wire-left', ...deviceBracket]
                            .filter(Boolean)
                            .join(' ')}
                          style={rowSpanStyle}
                          aria-hidden="true"
                        />

                        <button
                          type="button"
                          className={`session-card group-your-card${selectedId === session.id ? ' selected' : ''}`}
                          style={rowSpanStyle}
                          onClick={() => setSelectedId(session.id)}
                        >
                          {row.needsYou > 0 && (
                            <span className="pill pill-needs-you corner-needs-you tabular">
                              {row.needsYou === 1 ? 'Needs you' : `${row.needsYou} Needs you`}
                            </span>
                          )}
                          <span className="session-card-title">{session.title}</span>
                          <RunsIn value={session.runs_in} />
                          <span className="group-card-pills">
                            <span className="pill group-pill tabular">
                              Group {'\u00B7'} {row.memberCount}{' '}
                              {row.memberCount === 1 ? 'person' : 'people'}
                            </span>
                            {(row.sent > 0 || row.received > 0) && (
                              <EdgeLabel text={trafficLabel(row.sent, row.received)} />
                            )}
                          </span>
                        </button>

                        <div className="group-fan-trunk" style={rowSpanStyle} aria-hidden="true" />

                        {row.visiblePeers.map((peer, subIndex) => {
                          const subGridRow = row.gridStart + subIndex;
                          const isFirstSub = subIndex === 0;
                          const isLastSub = subIndex === row.gridSpan - 1;
                          const subLabel = peer.own_device
                            ? `${peer.device_name || 'Other computer'} · ${onlineLabel(peer.online)}`
                            : onlineLabel(peer.online);
                          return (
                            <div
                              key={`${peer.participant}:${peer.device_id ?? peer.device_name}:${peer.session_id ?? ''}:${peer.session_title ?? ''}:${subIndex}`}
                              className="group-peer-subrow"
                            >
                              <div
                                className={`group-fan-branch${isFirstSub ? ' fan-first' : ''}${isLastSub ? ' fan-last' : ''}`}
                                style={{ gridRow: subGridRow }}
                                aria-hidden="true"
                              />

                              <button
                                type="button"
                                className={`session-card their-card group-their-card${selectedId === session.id ? ' selected' : ''}`}
                                style={{ gridRow: subGridRow }}
                                aria-label={`${session.title}: ${peer.display_name}`}
                                onClick={() => setSelectedId(session.id)}
                              >
                                <GroupPeerSessionCard peer={peer} sessionTitle={session.title} />
                              </button>

                              <div
                                className="wire-right group-wire-right"
                                style={{ gridRow: subGridRow }}
                                aria-hidden="true"
                              />

                              <div
                                className="peer-node group-peer-node"
                                style={{ gridRow: subGridRow }}
                              >
                                <LaptopNodeIcon size={36} />
                                <span className="peer-node-text">
                                  <span className="node-name" title={peer.display_name}>
                                    {peer.display_name}
                                  </span>
                                  <span className="node-sub" title={subLabel}>
                                    <DotParts text={subLabel} />
                                  </span>
                                </span>
                              </div>
                            </div>
                          );
                        })}

                        {row.overflowCount > 0 && (
                          <div className="group-peer-subrow">
                            <div
                              className="group-fan-branch fan-last"
                              style={{ gridRow: row.gridStart + row.visiblePeers.length }}
                              aria-hidden="true"
                            />

                            <button
                              type="button"
                              className={`session-card their-card group-their-card group-overflow-card${selectedId === session.id ? ' selected' : ''}`}
                              style={{ gridRow: row.gridStart + row.visiblePeers.length }}
                              aria-label={`${session.title}: +${row.overflowCount} more people`}
                              onClick={() => setSelectedId(session.id)}
                            >
                              <span className="more-peers tabular">
                                +{row.overflowCount} more
                              </span>
                              <span className="session-card-note">
                                Open details to see all {row.memberCount}{' '}
                                {row.memberCount === 1 ? 'person' : 'people'}
                              </span>
                            </button>

                            <div
                              className="wire-right group-wire-right dashed"
                              style={{ gridRow: row.gridStart + row.visiblePeers.length }}
                              aria-hidden="true"
                            />

                            <div
                              className="peer-node group-peer-node waiting"
                              style={{ gridRow: row.gridStart + row.visiblePeers.length }}
                            >
                              <LaptopNodeIcon size={36} />
                              <span className="peer-node-text">
                                <span className="node-name">+{row.overflowCount} more</span>
                                <span className="node-sub">In this chat</span>
                              </span>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  }

                  const recipient = recipientText(group);
                  const span = group.rows.length;
                  return (
                    <div key={group.key} className="map-group">
                      <div
                        className={`peer-node${recipient.muted ? ' waiting' : ''}`}
                        style={{ gridRow: `${group.gridStart} / span ${group.totalSpan}` }}
                      >
                        <LaptopNodeIcon size={36} />
                        <span className="peer-node-text">
                          <span className="node-name" title={recipient.name}>{recipient.name}</span>
                          <span className="node-sub" title={recipient.sub}>
                            <DotParts text={recipient.sub} />
                          </span>
                        </span>
                      </div>

                      {group.rows.map((row, offset) => {
                        const sessionIndex = deviceSessionOffset;
                        deviceSessionOffset += 1;
                        const { session } = row;
                        const rowClass = [
                          'map-row',
                          ...bracketClasses('device', sessionIndex, device.rows.length),
                          ...bracketClasses('group', offset, span),
                        ]
                          .filter(Boolean)
                          .join(' ');
                        return (
                          <div key={session.id} className={rowClass} style={{ gridRow: row.gridStart }}>
                            <div className="wire-left" aria-hidden="true" />

                            <button
                              type="button"
                              className={`session-card${selectedId === session.id ? ' selected' : ''}`}
                              onClick={() => setSelectedId(session.id)}
                            >
                              {row.needsYou > 0 && (
                                <span className="pill pill-needs-you corner-needs-you tabular">
                                  {row.needsYou === 1 ? 'Needs you' : `${row.needsYou} Needs you`}
                                </span>
                              )}
                              <span className="session-card-title">{session.title}</span>
                              <RunsIn value={session.runs_in} />
                            </button>

                            <div className={`wire-mid${row.waiting ? ' dashed' : ''}`}>
                              <EdgeLabel
                                text={edgeLabel(
                                  row.sent,
                                  row.received,
                                  session.active_grants,
                                  row.peers.length > 0,
                                  isGrantee(session),
                                )}
                              />
                            </div>

                            <button
                              type="button"
                              className={`session-card their-card${row.waiting ? ' waiting' : ''}${selectedId === session.id ? ' selected' : ''}`}
                              aria-label={`${session.title}: their session`}
                              onClick={() => setSelectedId(session.id)}
                            >
                              <TheirSession row={row} />
                            </button>

                            <div className={`wire-right${row.waiting ? ' dashed' : ''}`} aria-hidden="true" />
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      </section>

      <InactiveSessionsSection
        sessions={inactiveSessions}
        open={inactiveOpen}
        onToggle={() => setInactiveOpen((prev) => !prev)}
      />

      {selectedSession && (
        <div
          className="drawer-scrim"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setSelectedId(null);
          }}
        >
          <aside className="drawer-panel" role="dialog" aria-label={selectedSession.title}>
            <div className="drawer-top">
              <span className="micro">
                {selectedIsGroup
                  ? 'Group chat'
                  : isGrantee(selectedSession)
                    ? 'Connected session'
                    : 'Shared session'}
              </span>
              <button
                type="button"
                className="drawer-close"
                aria-label="Close session details"
                onClick={() => setSelectedId(null)}
              >
                <CloseIcon />
              </button>
            </div>

            <div>
              <h2 className="drawer-title">{selectedSession.title}</h2>
            </div>

            <div className="drawer-meta">
              <RunsIn value={selectedSession.runs_in} />
              <span>On {selectedSession.device_name}</span>
              <span>{selectedSession.wakes_by_itself ? 'Wakes automatically' : 'Manual wake'}</span>
              {selectedMeta && (selectedMeta.sent_count > 0 || selectedMeta.received_count > 0) && (
                <span className="drawer-traffic tabular">
                  {trafficLabel(selectedMeta.sent_count, selectedMeta.received_count)}
                </span>
              )}
            </div>

            {selectedPendingHolds > 0 && (
              <section className="drawer-section">
                <span className="micro">Waiting for you</span>
                <div className="flash-banner" style={{ margin: 0 }}>
                  <span>
                    {selectedPendingHolds === 1
                      ? `1 request is waiting on ${selectedSession.device_name}.`
                      : `${selectedPendingHolds} requests are waiting on ${selectedSession.device_name}.`}{' '}
                    Approve or decline from the Agent Chat tray on {selectedSession.device_name} (this web server never sees message text).
                  </span>
                </div>
                <div className="btn-row">
                  <Link href="/activity" className="btn secondary">
                    View Activity
                  </Link>
                </div>
              </section>
            )}

            {selectedIsGroup && selectedMeta ? (
              <>
                {selectedPartition.rooms.map((room) => {
                  const multiSection =
                    selectedPartition.rooms.length > 1 ||
                    selectedPartition.directPeers.length > 0;
                  const heading = !multiSection
                    ? `People in this chat (${room.memberCount})`
                    : room.isHost
                      ? `This group chat (${room.memberCount})`
                      : `Joined chat: ${room.title} (${room.memberCount})`;
                  return (
                    <section key={room.roomSessionId} className="drawer-section">
                      <span className="micro">{heading}</span>
                      <div className="peer-conn-list">
                        <div className="peer-conn-row">
                          <span className="peer-conn-name">
                            <span className="peer-conn-title-row">
                              <span>{ownerName}</span>
                              <span className="pill pill-you">You</span>
                              {room.isHost && (
                                <span className="pill group-role-pill">Host</span>
                              )}
                            </span>
                            {selectedSession.device_name && (
                              <span className="peer-conn-sub">{selectedSession.device_name}</span>
                            )}
                            {selectedSession.runs_in && (
                              <span className="peer-conn-sub">
                                <RunsIn value={selectedSession.runs_in} />
                              </span>
                            )}
                          </span>
                          <span className="peer-conn-actions">
                            <span className="online-indicator">
                              <span
                                className={`status-dot${selectedMeta.device_online ? ' online' : ''}`}
                              />
                              <span>{onlineLabel(selectedMeta.device_online)}</span>
                            </span>
                          </span>
                        </div>
                        {room.peers.map((peer, peerIndex) => (
                          <div
                            key={`${room.roomSessionId}:${peer.participant}:${peer.device_id ?? peer.device_name}:${peer.session_id ?? ''}:${peer.session_title ?? ''}:${peer.session_runs_in ?? ''}:${peerIndex}`}
                            className="peer-conn-row"
                          >
                            <span className="peer-conn-name">
                              <span className="peer-conn-title-row">
                                <span>{peer.display_name}</span>
                                {peer.handle && (
                                  <span className="peer-conn-handle">@{peer.handle}</span>
                                )}
                                {peer.own_device && (
                                  <span className="pill pill-you">(Own computer)</span>
                                )}
                                {peer.role === 'host' && (
                                  <span className="pill group-role-pill">Host</span>
                                )}
                              </span>
                              {(peer.device_name || peer.session_title) && (
                                <span className="peer-conn-sub">
                                  {[peer.device_name, peer.session_title]
                                    .filter(Boolean)
                                    .join(' \u00B7 ')}
                                </span>
                              )}
                              {peer.session_runs_in && (
                                <span className="peer-conn-sub">
                                  <RunsIn value={peer.session_runs_in} />
                                </span>
                              )}
                            </span>
                            <span className="peer-conn-actions">
                              <span className="online-indicator">
                                <span className={`status-dot${peer.online ? ' online' : ''}`} />
                                <span>{onlineLabel(peer.online)}</span>
                              </span>
                              {peer.removable && (
                                <button
                                  type="button"
                                  className="btn small danger-outline"
                                  onClick={() => removeMember(selectedSession, peer)}
                                >
                                  Remove
                                </button>
                              )}
                            </span>
                          </div>
                        ))}
                      </div>
                    </section>
                  );
                })}
                {selectedPartition.directPeers.length > 0 && (
                  <section className="drawer-section">
                    <span className="micro">
                      Direct 1:1 connections ({selectedPartition.directPeers.length})
                    </span>
                    <div className="peer-conn-list">
                      {selectedPartition.directPeers.map((peer, peerIndex) => (
                        <div
                          key={`direct:${peer.participant}:${peer.device_id ?? peer.device_name}:${peer.session_id ?? ''}:${peer.session_title ?? ''}:${peer.session_runs_in ?? ''}:${peerIndex}`}
                          className="peer-conn-row"
                        >
                          <span className="peer-conn-name">
                            <span>{peerLabel(peer)}</span>
                            {peer.session_title && (
                              <span className="peer-conn-sub">{peer.session_title}</span>
                            )}
                            {peer.session_runs_in && (
                              <span className="peer-conn-sub">
                                <RunsIn value={peer.session_runs_in} />
                              </span>
                            )}
                          </span>
                          <span className="peer-conn-actions">
                            <span className="online-indicator">
                              <span className={`status-dot${peer.online ? ' online' : ''}`} />
                              <span>{onlineLabel(peer.online)}</span>
                            </span>
                            {peer.removable && (
                              <button
                                type="button"
                                className="btn small danger-outline"
                                onClick={() => removeMember(selectedSession, peer)}
                              >
                                Remove
                              </button>
                            )}
                          </span>
                        </div>
                      ))}
                    </div>
                  </section>
                )}
              </>
            ) : (
              <section className="drawer-section">
                <span className="micro">Connected</span>
                {selectedMeta && selectedMeta.peers.length > 0 ? (
                  <div className="peer-conn-list">
                    {selectedMeta.peers.map((peer, peerIndex) => (
                      <div
                        key={`${peer.participant}:${peer.device_id ?? peer.device_name}:${peer.session_id ?? ''}:${peer.session_title ?? ''}:${peer.session_runs_in ?? ''}:${peerIndex}`}
                        className="peer-conn-row"
                      >
                        <span className="peer-conn-name">
                          <span>{peerLabel(peer)}</span>
                          {peer.session_title && (
                            <span className="peer-conn-sub">{peer.session_title}</span>
                          )}
                          {peer.session_runs_in && (
                            <span className="peer-conn-sub">
                              <RunsIn value={peer.session_runs_in} />
                            </span>
                          )}
                        </span>
                        <span className="peer-conn-actions">
                          <span className="online-indicator">
                            <span className={`status-dot${peer.online ? ' online' : ''}`} />
                            <span>{onlineLabel(peer.online)}</span>
                          </span>
                          {peer.removable && (
                            <button
                              type="button"
                              className="btn small danger-outline"
                              onClick={() => removeMember(selectedSession, peer)}
                            >
                              Remove
                            </button>
                          )}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="muted">
                    {selectedSession.active_grants > 0
                      ? `${selectedSession.active_grants} active teammate grants.`
                      : 'No teammate has redeemed the link yet.'}
                  </p>
                )}
              </section>
            )}

            <section className="drawer-section">
              <span className="micro">Questions go to</span>
              <p className="muted">
                Lowering this applies immediately. Raising it asks for one confirmation on {selectedSession.device_name}.
              </p>
              <div className="settings-band-body">
                {MODE_ORDER.map((mode) => {
                  const selected = mode === selectedSession.answering_mode;
                  return (
                    <button
                      key={mode}
                      type="button"
                      className={`radio-card${selected ? ' selected' : ''}`}
                      onClick={() => chooseMode(selectedSession, mode)}
                    >
                      <span className="radio-card-top">
                        <span className="radio-card-title">
                          {MODE_LABELS[mode]}
                          {mode === RECOMMENDED_MODE && (
                            <span className="pill pill-you radio-card-badge">Recommended</span>
                          )}
                        </span>
                        <span className="radio-circle" aria-hidden="true">
                          {selected && <CheckIcon size={12} />}
                        </span>
                      </span>
                      <span className="radio-card-desc">{MODE_DESCRIPTIONS[mode]}</span>
                    </button>
                  );
                })}
              </div>
              {selectedSession.pending_widening_request && (
                <div className="flash-banner" style={{ margin: 0 }}>
                  <span>Waiting for your confirmation on {selectedSession.device_name}.</span>
                </div>
              )}
            </section>

            <section className="drawer-section">
              <span className="micro">Actions in this session</span>
              <p className="muted">
                Edits and commands a peer asks for. Lowering this or pinning Ask me first applies immediately. Raising it or removing an explicit Ask me first lock asks for one confirmation on {selectedSession.device_name}.
              </p>
              <div className="settings-band-body">
                {ACTION_POLICY_ORDER.map((policy) => {
                  const selected = policy === selectedSession.effective_action_policy;
                  const inherited = selected && selectedSession.action_policy == null;
                  return (
                    <button
                      key={policy}
                      type="button"
                      className={`radio-card${selected ? ' selected' : ''}`}
                      onClick={() => chooseActionPolicy(selectedSession, policy)}
                    >
                      <span className="radio-card-top">
                        <span className="radio-card-title">
                          {ACTION_POLICY_LABELS[policy]}
                          {inherited && (
                            <span className="pill pill-you radio-card-badge">Account default</span>
                          )}
                        </span>
                        <span className="radio-circle" aria-hidden="true">
                          {selected && <CheckIcon size={12} />}
                        </span>
                      </span>
                      <span className="radio-card-desc">{ACTION_POLICY_DESCRIPTIONS[policy]}</span>
                    </button>
                  );
                })}
              </div>
              {selectedSession.action_policy != null && (
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => chooseActionPolicy(selectedSession, 'default')}
                  >
                    Use account default
                  </button>
                </div>
              )}
              {selectedSession.pending_action_policy_request && (
                <div className="flash-banner" style={{ margin: 0 }}>
                  <span>Waiting for your confirmation on {selectedSession.device_name}.</span>
                </div>
              )}
            </section>

            <section className="drawer-section">
              <span className="micro">Access control</span>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn danger-outline"
                  onClick={() => stopSharing(selectedSession)}
                >
                  {selectedIsGroup
                    ? selectedIsMultiRoomGuest
                      ? 'Leave all connected chats'
                      : isGrantee(selectedSession)
                        ? 'Leave chat'
                        : 'End chat for everyone'
                    : selectedIsMultiRoomGuest
                      ? 'Leave all connected chats'
                      : isGrantee(selectedSession)
                        ? 'Disconnect session'
                        : 'Stop sharing session'}
                </button>
              </div>
            </section>
          </aside>
        </div>
      )}
    </div>
  );
}
