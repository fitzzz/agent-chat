//! Inertia dashboard pages. Every page's props are a frozen `agentchat_server_contract::web` DTO,
//! so the React views (typed by the generated `contracts.d.ts`) hold zero business logic and can
//! be swapped for Round-2 UI winners without touching this module.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use agentchat_protocol::{AnsweringMode, DeviceId, ParticipantId, SharedSessionId};
use agentchat_server_contract::SettingRequestKind;
use agentchat_server_contract::web::{
    ActivityPage, ConnectorInfoDto, DashboardPage, DevicesPage, InactiveSessionDto, InstallPage,
    LinkDevicePage, ManagedSessionDto, PeoplePage, SessionPeerDto, SessionWebMetaDto, SessionsPage,
    SettingsPage,
};
use laravel::auth::{Auth, Authenticated};
use laravel::container::Inject;
use laravel::hash::Password;
use laravel::head::{self, Head, Robots};
use laravel::inertia::{self, Page};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::ValidRequest;

use super::home;
use crate::config::ServerSettings;
use crate::domain::callback::{ValidatedCallback, validate_loopback_callback};
use crate::domain::limits::{
    LINK_ATTEMPTS_PER_MINUTE_PER_IP, LINK_ATTEMPTS_PER_MINUTE_PER_USER,
    LOGIN_ATTEMPTS_PER_MINUTE_PER_ACCOUNT, LOGIN_ATTEMPTS_PER_MINUTE_PER_IP,
    REGISTER_ATTEMPTS_PER_MINUTE_PER_IP,
};
use crate::domain::secrets::normalize_user_code;
use crate::domain::settings::{
    ModeChange, ROLE_GRANTEE, ROLE_OWNER, classify_mode_change, parse_mode, parse_policy_choice,
};
use crate::domain::{
    clean_label, is_valid_email, is_valid_handle, now_ms, to_ts, validate_password,
};
use crate::http::extract::QueryParams;
use crate::http::handlers::api::friends::{
    check_friend_request_throttle, load_friends_overview, normalize_handle_input,
};
use crate::http::handlers::api::policy;
use crate::http::handlers::api::sync::{WidenModePayload, managed_sessions, notify_stopped};
use crate::http::support::{
    directory_entries, install_commands, notify_device, notify_user, notify_users_bulk,
    notify_users_except_device, server_url,
};
use crate::relay::hub::{Hub, HubEvent, Signal};
use crate::store::friends::FriendRequestOutcome;
use crate::store::settings::MODE_KINDS;
use crate::store::shares::SessionRow;
use crate::store::users::{UserRow, UserSettings};
use crate::store::{activity, devices, friends, logins, settings, shares, users};

const CONNECTOR_CATALOG: [(&str, &str); 6] = [
    ("antigravity", "Antigravity"),
    ("claude-code", "Claude Code"),
    ("codex", "Codex"),
    ("grokbot", "GrokBot"),
    ("herdr", "Herdr"),
    ("paseo", "Paseo"),
];

fn normalize_tool_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace([' ', '_'], "-")
}

/// Splits composite `"<harness> in <host>"` labels (e.g. `"Codex in Herdr"`) into their
/// normalized tool keys, mirroring `SharedSessionsMap.tsx::parseRunsIn`.
fn tool_keys_from_runs_in(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find(" in ") {
        let harness = trimmed[..pos].trim();
        let host = trimmed[pos + 4..].trim();
        let mut keys = Vec::with_capacity(3);
        if !harness.is_empty() {
            keys.push(normalize_tool_key(harness));
        }
        if !host.is_empty() {
            keys.push(normalize_tool_key(host));
        }
        keys.push(normalize_tool_key(trimmed));
        return keys;
    }
    vec![normalize_tool_key(trimmed)]
}

fn connector_catalog(active_sessions: &[SessionRow]) -> Vec<ConnectorInfoDto> {
    let active: HashSet<String> = active_sessions
        .iter()
        .flat_map(|s| tool_keys_from_runs_in(&s.runs_in))
        .collect();
    CONNECTOR_CATALOG
        .iter()
        .map(|(id, name)| {
            let norm_name = normalize_tool_key(name);
            let enabled = active.contains(*id)
                || active.contains(&norm_name)
                || (*id == "t3code" && active.contains("t3-code"));
            ConnectorInfoDto {
                id: (*id).to_owned(),
                name: (*name).to_owned(),
                enabled,
            }
        })
        .collect()
}

fn map_peer_rows(
    viewer_user_id: i64,
    now: i64,
    is_active: bool,
    rows: Option<&Vec<shares::SessionPeerRow>>,
) -> Vec<SessionPeerDto> {
    let mut peers = Vec::new();
    if let Some(rows) = rows {
        for row in rows {
            if let Ok(participant) = ParticipantId::parse(&row.user_public_id) {
                let device_id = row
                    .device_public_id
                    .as_deref()
                    .and_then(|raw| DeviceId::parse(raw).ok());
                let session_id = row
                    .peer_session_public_id
                    .as_deref()
                    .and_then(|raw| SharedSessionId::parse(raw).ok());
                let room_session_id = row
                    .room_session_public_id
                    .as_deref()
                    .and_then(|raw| SharedSessionId::parse(raw).ok());
                peers.push(SessionPeerDto {
                    participant,
                    display_name: row.display_name.clone(),
                    handle: row.handle.clone(),
                    online: is_active && row.online(now),
                    device_name: row.device_name.clone().unwrap_or_default(),
                    session_title: row.session_title.clone(),
                    own_device: row.user_id == viewer_user_id,
                    session_runs_in: row.session_runs_in.clone(),
                    role: row.role.clone(),
                    device_id,
                    session_id,
                    removable: is_active && row.removable,
                    room_session_id,
                    room_title: row.room_title.clone(),
                });
            }
        }
    }
    // Host first on group chats, then teammates, then own devices (stable so the query's name
    // order holds within each bucket). For 1:1 sessions (`role == None`) this matches
    // `own_device` order identically.
    peers.sort_by_key(|peer| (peer.role.as_deref() != Some("host"), peer.own_device));
    peers
}

/// Batched web map metadata for active sessions AND inactive (stopped) session DTOs in constant
/// query count (zero N+1): peers on BOTH ends of every tunnel, viewer-relative `sent` / `received`
/// traffic, answered / needs-you counts, and whether the viewer's own device hosting each active
/// session is online.
async fn session_web_data(
    viewer_user_id: i64,
    active: &[SessionRow],
    managed: &[ManagedSessionDto],
    inactive: &[SessionRow],
) -> laravel::Result<(BTreeMap<String, SessionWebMetaDto>, Vec<InactiveSessionDto>)> {
    if active.is_empty() && inactive.is_empty() {
        return Ok((BTreeMap::new(), Vec::new()));
    }
    let now = now_ms();
    let traffic_by_session = activity::session_traffic_counts(viewer_user_id).await?;
    let mut device_ids: Vec<i64> = active
        .iter()
        .chain(inactive.iter())
        .map(|s| s.device_id)
        .collect();
    device_ids.sort_unstable();
    device_ids.dedup();
    let devices_by_id = devices::find_many(&device_ids).await?;

    let mut out = BTreeMap::new();
    if !active.is_empty() {
        let active_ids: Vec<i64> = active.iter().map(|s| s.id).collect();
        let peers_by_session = shares::session_peers(active).await?;
        let counts_by_session = activity::counts_for_sessions(&active_ids).await?;
        let pending_counts: HashMap<&str, u32> = managed
            .iter()
            .map(|s| {
                let count = u32::from(s.pending_widening_request.is_some())
                    + u32::from(s.pending_action_policy_request.is_some());
                (s.id.as_str(), count)
            })
            .collect();

        for session in active {
            let peers = map_peer_rows(viewer_user_id, now, true, peers_by_session.get(&session.id));
            let counts = counts_by_session
                .get(&session.id)
                .copied()
                .unwrap_or_default();
            let traffic = traffic_by_session
                .get(&session.id)
                .copied()
                .unwrap_or_default();
            let extra_pending = pending_counts
                .get(session.public_id.as_str())
                .copied()
                .unwrap_or(0);
            let is_group = session.group_chat || peers.iter().any(|p| p.role.is_some());
            let member_count = if is_group {
                let distinct_others: HashSet<&ParticipantId> = peers
                    .iter()
                    .filter(|p| {
                        !p.own_device
                            && if session.group_chat {
                                p.room_session_id
                                    .as_ref()
                                    .is_some_and(|id| id.as_str() == session.public_id)
                            } else {
                                p.room_session_id.is_some()
                            }
                    })
                    .map(|p| &p.participant)
                    .collect();
                u32::try_from(distinct_others.len().saturating_add(1)).unwrap_or(u32::MAX)
            } else {
                0
            };
            out.insert(
                session.public_id.clone(),
                SessionWebMetaDto {
                    peers,
                    answered_count: counts.answered,
                    needs_you_count: counts.needs_you.saturating_add(extra_pending),
                    sent_count: traffic.sent,
                    received_count: traffic.received,
                    device_online: devices_by_id
                        .get(&session.device_id)
                        .is_some_and(|device| device.is_online(now)),
                    group: is_group,
                    member_count,
                },
            );
        }
    }

    let mut inactive_dtos = Vec::new();
    if !inactive.is_empty() {
        let inactive_peers = shares::inactive_session_peers(inactive).await?;
        let mut sorted_inactive: Vec<&SessionRow> = inactive.iter().collect();
        sorted_inactive.sort_by(|a, b| {
            b.stopped_at
                .unwrap_or(0)
                .cmp(&a.stopped_at.unwrap_or(0))
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| b.id.cmp(&a.id))
        });
        inactive_dtos.reserve(sorted_inactive.len());
        for session in sorted_inactive {
            let Some(stopped_at) = session.stopped_at else {
                continue;
            };
            let device = devices_by_id
                .get(&session.device_id)
                .ok_or_else(|| laravel::abort_with(500, "session device vanished"))?;
            let traffic = traffic_by_session
                .get(&session.id)
                .copied()
                .unwrap_or_default();
            let peers = map_peer_rows(viewer_user_id, now, false, inactive_peers.get(&session.id));
            inactive_dtos.push(InactiveSessionDto {
                id: session.session_id()?,
                device_id: device.device_id()?,
                device_name: device.name.clone(),
                title: session.title.clone(),
                runs_in: session.runs_in.clone(),
                role: session.role().to_owned(),
                stopped_at: to_ts(stopped_at),
                peers,
                sent_count: traffic.sent,
                received_count: traffic.received,
            });
        }
    }

    Ok((out, inactive_dtos))
}

/// Which band of the Shared sessions map a session belongs to: sessions reaching a teammate come
/// first, then tunnels between your own computers, then links nobody has joined yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MapGroup {
    Teammate,
    OwnComputers,
    Waiting,
}

/// Per-row sort key of the Shared sessions map: busiest wire first, then newest, then title and
/// id as stable tie-breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MapRowKey {
    traffic: u64,
    created_at: i64,
    title: String,
    id: String,
}

impl Ord for MapRowKey {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .traffic
            .cmp(&self.traffic)
            .then_with(|| other.created_at.cmp(&self.created_at))
            .then_with(|| self.title.cmp(&other.title))
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for MapRowKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The band and recipient a row belongs to. Rows sharing a recipient are drawn contiguously so the
/// map's right-side bracket can merge them into one recipient node: a teammate groups by
/// participant (any of their devices), one of your own computers groups by device, and a waiting
/// or redeemed-but-unpaired link is a group of its own.
fn map_recipient(
    session: &ManagedSessionDto,
    meta: Option<&SessionWebMetaDto>,
) -> (MapGroup, String) {
    if let Some(m) = meta
        && m.group
        && m.peers.len() >= 2
    {
        let group = if m.peers.iter().all(|p| p.own_device) {
            MapGroup::OwnComputers
        } else {
            MapGroup::Teammate
        };
        return (group, format!("group:{}", session.id.as_str()));
    }
    let peers = meta.map_or(&[][..], |m| m.peers.as_slice());
    let primary = peers
        .iter()
        .find(|p| !p.own_device)
        .or_else(|| peers.first());
    match primary {
        Some(peer) if !peer.own_device => (
            MapGroup::Teammate,
            format!("participant:{}", peer.participant.as_str()),
        ),
        Some(peer) => (
            MapGroup::OwnComputers,
            format!("device:{}:{}", peer.participant.as_str(), peer.device_name),
        ),
        // Redeemed by someone whose device has not paired a session back yet.
        None if session.active_grants > 0 => (
            MapGroup::Teammate,
            format!("session:{}", session.id.as_str()),
        ),
        None => (
            MapGroup::Waiting,
            format!("session:{}", session.id.as_str()),
        ),
    }
}

/// Orders the map rows deterministically so repeated loads never reshuffle, keeping BOTH sides of
/// the map contiguous: first your own computer hosting the session (online computers first, then
/// the computer whose busiest / newest row ranks first), so each computer's rows sit under one
/// left bracket; then, within that computer, the band (teammates, own computers, waiting); then
/// recipient groups (each ranked by its busiest / newest row, so every recipient's rows sit under
/// one right bracket); then busiest / newest within the group.
fn order_for_map(
    sessions: &mut [ManagedSessionDto],
    meta: &BTreeMap<String, SessionWebMetaDto>,
    active: &[SessionRow],
) {
    struct Row<'a> {
        device: &'a str,
        online: bool,
        group: MapGroup,
        recipient: String,
        key: MapRowKey,
    }
    let created: HashMap<&str, i64> = active
        .iter()
        .map(|s| (s.public_id.as_str(), s.created_at))
        .collect();
    let rows: Vec<Row<'_>> = sessions
        .iter()
        .map(|s| {
            let session_meta = meta.get(s.id.as_str());
            let (group, recipient) = map_recipient(s, session_meta);
            Row {
                device: s.device_id.as_str(),
                online: session_meta.is_some_and(|m| m.device_online),
                group,
                recipient,
                key: MapRowKey {
                    traffic: session_meta
                        .map_or(0, |m| u64::from(m.sent_count) + u64::from(m.received_count)),
                    created_at: created.get(s.id.as_str()).copied().unwrap_or_default(),
                    title: s.title.to_lowercase(),
                    id: s.id.as_str().to_owned(),
                },
            }
        })
        .collect();
    // Each group ranks by its own first row, so a group never splits around another.
    let mut device_best: HashMap<&str, &MapRowKey> = HashMap::new();
    let mut recipient_best: HashMap<(&str, MapGroup, &str), &MapRowKey> = HashMap::new();
    for row in &rows {
        let slot = device_best.entry(row.device).or_insert(&row.key);
        if row.key < **slot {
            *slot = &row.key;
        }
        let slot = recipient_best
            .entry((row.device, row.group, row.recipient.as_str()))
            .or_insert(&row.key);
        if row.key < **slot {
            *slot = &row.key;
        }
    }
    let rank = |index: usize| {
        let row = &rows[index];
        (
            !row.online,
            device_best.get(row.device).copied().unwrap_or(&row.key),
            row.device,
            row.group,
            recipient_best
                .get(&(row.device, row.group, row.recipient.as_str()))
                .copied()
                .unwrap_or(&row.key),
            row.recipient.as_str(),
            &row.key,
        )
    };
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by(|&a, &b| rank(a).cmp(&rank(b)));
    let sorted: Vec<ManagedSessionDto> = order.iter().map(|&i| sessions[i].clone()).collect();
    sessions.clone_from_slice(&sorted);
}

/// `GET /login`
#[laravel::auth::page(login)]
pub async fn show_login() -> Page {
    let origin = server_url();
    head::merge(
        Head::new()
            .title("Sign In")
            .description("Sign in to your Agent Chat account to manage shared agent sessions, linked computers, friends, and local answering policies.")
            .canonical_url(format!("{origin}/login"))
            .robots([Robots::NoIndex, Robots::Follow]),
    );
    inertia::render("Login", ())
}

#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct LoginForm {
    #[transform(lowercase)]
    #[validate(required, max_length(255))]
    pub email: String,
    #[validate(required)]
    pub password: Password,
}

/// `POST /login` (5 attempts/min per canonical account identity + 20/min per source IP,
/// reserved atomically before password verification to bound concurrent bcrypt checks).
pub async fn login(
    auth: Auth<UserRow>,
    form: ValidRequest<LoginForm>,
) -> laravel::Result<Redirect> {
    let ip = form.request().ip();
    let ip_limit = Limit::per_minute(LOGIN_ATTEMPTS_PER_MINUTE_PER_IP);
    let ip_key = format!("login:ip:{ip}");
    rate_limit::attempt(&ip_key, ip_limit).await??;

    let normalized = form.email.trim().to_lowercase();
    let identity = match users::find_for_login(&normalized).await? {
        Some(user) => format!("user:{}", user.id),
        None => format!("raw:{normalized}"),
    };
    let account_limit = Limit::per_minute(LOGIN_ATTEMPTS_PER_MINUTE_PER_ACCOUNT);
    let account_key = format!("login:account:{identity}");
    rate_limit::attempt(&account_key, account_limit).await??;

    auth.attempt(&normalized, &form.password).await?;
    rate_limit::clear(&account_key).await?;
    Ok(Redirect::intended(home::show, ()))
}

/// `GET /register`
pub async fn show_register() -> Page {
    let origin = server_url();
    head::merge(
        Head::new()
            .title("Create an Account")
            .description("Create a free Agent Chat account to link your Linux or macOS machines and share encrypted sessions across Claude Code, Codex, and MCP tools.")
            .canonical_url(format!("{origin}/register"))
            .robots([Robots::NoIndex, Robots::Follow]),
    );
    inertia::render("Register", ())
}

#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct RegisterForm {
    #[transform(lowercase)]
    #[validate(required, max_length(64))]
    pub handle: String,
    #[validate(required, max_length(120))]
    pub name: String,
    #[transform(lowercase)]
    #[validate(required, max_length(255))]
    pub email: String,
    #[validate(required)]
    pub password: Password,
    #[validate(required)]
    pub password_confirmation: Password,
}

/// `POST /register`: self-service email + password registration (rate-limited per IP).
pub async fn register(
    auth: Auth<UserRow>,
    form: ValidRequest<RegisterForm>,
) -> laravel::Result<Redirect> {
    let ip = form.request().ip();
    let ip_limit = Limit::per_minute(REGISTER_ATTEMPTS_PER_MINUTE_PER_IP);
    let ip_key = format!("register:ip:{ip}");
    if rate_limit::attempt(&ip_key, ip_limit).await?.is_err() {
        return Err(laravel::abort_with(
            429,
            "too many registration attempts; wait a minute and try again",
        ));
    }

    let handle = form.handle.trim().to_ascii_lowercase();
    if !is_valid_handle(&handle) {
        laravel::validation::invalid!(
            handle => "Handles use lowercase letters, numbers, '.', '-', and '_'."
        );
    }
    let Some(name) = clean_label(&form.name) else {
        laravel::validation::invalid!(name => "Enter a display name.");
    };
    let email = form.email.trim().to_ascii_lowercase();
    if !is_valid_email(&email) {
        laravel::validation::invalid!(email => "Enter a valid email address.");
    }
    if let Err(msg) = validate_password(form.password.as_str()) {
        laravel::validation::invalid!(password => msg);
    }
    if form.password.as_str() != form.password_confirmation.as_str() {
        laravel::validation::invalid!(
            password_confirmation => "Passwords do not match."
        );
    }
    if users::find_by_handle(&handle).await?.is_some() {
        laravel::validation::invalid!(handle => "That handle is already taken.");
    }
    if users::find_by_email(&email).await?.is_some() {
        laravel::validation::invalid!(email => "An account with that email already exists.");
    }

    let created = match users::create(&handle, &name, &email, form.password.as_str()).await {
        Ok(user) => user,
        Err(err) if laravel::db::is_unique_violation(&err) => {
            if users::find_by_handle(&handle).await?.is_some() {
                laravel::validation::invalid!(handle => "That handle is already taken.");
            }
            laravel::validation::invalid!(email => "An account with that email already exists.");
        }
        Err(err) => return Err(err),
    };

    auth.login(&created).await?;
    Ok(Redirect::intended(home::show, ()))
}

/// `POST /logout`
pub async fn logout(auth: Auth<UserRow>) -> laravel::Result<Redirect> {
    auth.logout().await?;
    Ok(Redirect::to("/login"))
}

/// Shared dashboard rendering for the authenticated root route and the optional home handler.
pub async fn dashboard_for(user: UserRow) -> laravel::Result<Page> {
    head::merge(
        Head::new()
            .title("Shared sessions")
            .robots([Robots::NoIndex, Robots::NoFollow]),
    );
    let now = now_ms();
    let (active, inactive): (Vec<_>, Vec<_>) = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .partition(|s| s.stopped_at.is_none());
    let active_sessions = active.len();
    let mut managed = managed_sessions(&active).await?;
    let (session_meta, inactive_sessions) =
        session_web_data(user.id, &active, &managed, &inactive).await?;
    order_for_map(&mut managed, &session_meta, &active);
    let online_devices = devices::for_user(user.id, false)
        .await?
        .iter()
        .filter(|device| device.is_online(now))
        .count();
    Ok(inertia::render(
        "Dashboard",
        DashboardPage {
            user_handle: user.handle.clone(),
            user_name: user.name.clone(),
            active_sessions: u32::try_from(active_sessions).unwrap_or(u32::MAX),
            online_devices: u32::try_from(online_devices).unwrap_or(u32::MAX),
            pending_setting_requests: u32::try_from(
                settings::count_pending_for_user(user.id).await?,
            )
            .unwrap_or(u32::MAX),
            recent_activity: activity::recent(user.id, 10).await?,
            sessions: managed,
            session_meta,
            server_url: server_url(),
            inactive_sessions,
        },
    ))
}

/// Authenticated dashboard rendering used by the root landing handler.
pub async fn dashboard(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    dashboard_for(user).await
}

/// `GET /people` (and `GET /friends`): session-connected peers, accepted friends, and yourself
/// only. Never lists unrelated accounts on the server (P-17/T-53).
pub async fn people(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let (accepted_friend_ids, incoming_requests, outgoing_requests) =
        load_friends_overview(user.id).await?;
    let mut visible_ids = shares::related_user_ids(user.id).await?;
    visible_ids.extend(accepted_friend_ids.iter().copied());
    visible_ids.push(user.id);
    visible_ids.sort_unstable();
    visible_ids.dedup();

    let users_by_id = users::find_many(&visible_ids).await?;
    let mut visible_users: Vec<UserRow> = users_by_id.into_values().collect();
    visible_users.sort_by(|a, b| a.handle.cmp(&b.handle));

    let accepted_set: HashSet<i64> = accepted_friend_ids.into_iter().collect();
    let friend_ids: Vec<String> = visible_users
        .iter()
        .filter(|entry_user| accepted_set.contains(&entry_user.id))
        .map(|entry_user| entry_user.public_id.clone())
        .collect();
    let participants = directory_entries(&visible_users).await?;

    let active: Vec<_> = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .filter(|s| s.stopped_at.is_none())
        .collect();
    let peers = shares::session_peers(&active).await?;
    let mut shared_sessions_by_peer: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for session in &active {
        if let Some(rows) = peers.get(&session.id) {
            for row in rows {
                let list = shared_sessions_by_peer
                    .entry(row.user_public_id.clone())
                    .or_default();
                if !list.contains(&session.title) {
                    list.push(session.title.clone());
                }
            }
        }
    }
    Ok(inertia::render(
        "People",
        PeoplePage {
            participants,
            current_user_handle: user.handle.clone(),
            shared_sessions_by_peer,
            own_shared_session_count: u32::try_from(active.len()).unwrap_or(u32::MAX),
            server_url: server_url(),
            friend_ids,
            incoming_requests,
            outgoing_requests,
        },
    ))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct FriendRequestForm {
    #[validate(required, max_length(65))]
    pub handle: String,
}

/// `POST /friends/request`: send a friend request by exact handle (rate-limited).
pub async fn send_friend_request(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    form: ValidRequest<FriendRequestForm>,
) -> laravel::Result<Redirect> {
    let ip = form.request().ip().to_string();
    check_friend_request_throttle(user.id, &ip).await?;
    let handle = normalize_handle_input(&form.handle);
    if !is_valid_handle(&handle) {
        laravel::validation::invalid!(
            handle => "Handles use lowercase letters, numbers, '.', '-', and '_'."
        );
    }
    let Some(target) = users::find_by_handle(&handle).await? else {
        laravel::validation::invalid!(handle => "No user found with that handle.");
    };
    if target.id == user.id {
        laravel::validation::invalid!(handle => "You cannot add yourself as a friend.");
    }
    let status = match friends::send_request(user.id, target.id).await? {
        FriendRequestOutcome::Sent => format!("Friend request sent to @{}.", target.handle),
        FriendRequestOutcome::AcceptedMutual => {
            notify_users_bulk(&hub, &[user.id, target.id], "directory").await?;
            format!("You and @{} are now friends.", target.handle)
        }
        FriendRequestOutcome::AlreadyFriends => {
            format!("You are already friends with @{}.", target.handle)
        }
        FriendRequestOutcome::AlreadyPending => {
            format!("Friend request to @{} is already pending.", target.handle)
        }
    };
    Ok(Redirect::back().with("status", status))
}

/// `POST /friends/{handle}/accept`
pub async fn accept_friend_request(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params(raw_handle): Params<String>,
) -> laravel::Result<Redirect> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend request not found"));
    };
    if !friends::accept(user.id, other.id).await? {
        return Err(laravel::abort_with(404, "friend request not found"));
    }
    notify_users_bulk(&hub, &[user.id, other.id], "directory").await?;
    Ok(Redirect::back().with(
        "status",
        format!("Accepted friend request from @{}.", other.handle),
    ))
}

/// `POST /friends/{handle}/decline`
pub async fn decline_friend_request(
    Authenticated(user): Authenticated<UserRow>,
    Params(raw_handle): Params<String>,
) -> laravel::Result<Redirect> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend request not found"));
    };
    if !friends::decline_or_cancel(user.id, other.id).await? {
        return Err(laravel::abort_with(404, "friend request not found"));
    }
    Ok(Redirect::back().with("status", "Friend request removed."))
}

/// `POST /friends/{handle}/remove`
pub async fn remove_friend(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params(raw_handle): Params<String>,
) -> laravel::Result<Redirect> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend not found"));
    };
    if !friends::remove(user.id, other.id).await? {
        return Err(laravel::abort_with(404, "friend not found"));
    }
    notify_users_bulk(&hub, &[user.id, other.id], "directory").await?;
    Ok(Redirect::back().with("status", format!("Removed @{} from friends.", other.handle)))
}

/// `GET /sessions`
pub async fn sessions(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let (active, inactive): (Vec<_>, Vec<_>) = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .partition(|session| session.stopped_at.is_none());
    let mut out = managed_sessions(&active).await?;
    let (session_meta, inactive_sessions) =
        session_web_data(user.id, &active, &out, &inactive).await?;
    order_for_map(&mut out, &session_meta, &active);
    Ok(inertia::render(
        "Sessions",
        SessionsPage {
            sessions: out,
            user_name: user.name,
            session_meta,
            server_url: server_url(),
            inactive_sessions,
        },
    ))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct ModeForm {
    #[validate(required)]
    pub mode: String,
}

/// The outcome of a web answering-mode change (Law L8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeOutcome {
    Unchanged,
    /// Applied immediately and pushed to the device.
    Tightened,
    /// Queued as a `setting_request` for one local confirmation on the device.
    Requested,
}

/// Applies a dashboard answering-mode change for a session owned by `user_id`, serialized
/// atomically under the session row lock and publishing notifications only after commit.
///
/// # Errors
///
/// `404` when the session does not belong to the participant.
pub async fn change_mode(
    hub: &Hub,
    user_id: i64,
    session_public_id: &str,
    requested: AnsweringMode,
) -> laravel::Result<ModeOutcome> {
    let session_ref = shares::find_session_by_public_id(session_public_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let device = devices::find(session_ref.device_id)
        .await?
        .filter(|device| device.user_id == user_id)
        .ok_or_else(|| laravel::abort(404))?;
    let session_pk = session_ref.id;
    let device_pk = device.id;

    let outcome = laravel::db::transaction(async |_tx| {
        settings::lock_session(session_pk).await?;
        let session = shares::find_session(session_pk)
            .await?
            .ok_or_else(|| laravel::abort(404))?;
        if session.stopped_at.is_some() {
            return Err(laravel::abort_with(409, "that session is no longer shared"));
        }
        let current = session.mode()?;
        match classify_mode_change(current, requested) {
            ModeChange::Unchanged => Ok(ModeOutcome::Unchanged),
            ModeChange::Tighten => {
                if !shares::set_session_mode(session.id, requested).await? {
                    return Err(laravel::abort_with(409, "that session is no longer shared"));
                }
                settings::expire_pending_for_session_kinds(session.id, &MODE_KINDS).await?;
                Ok(ModeOutcome::Tightened)
            }
            ModeChange::Widen => {
                let payload = serde_json::to_value(WidenModePayload {
                    session: session.session_id()?,
                    from: current,
                    to: requested,
                })?;
                settings::queue(
                    user_id,
                    device_pk,
                    Some(session.id),
                    SettingRequestKind::WidenAnsweringMode,
                    &payload,
                )
                .await?;
                Ok(ModeOutcome::Requested)
            }
        }
    })
    .await?;

    match outcome {
        ModeOutcome::Tightened => notify_device(hub, device_pk, "sessions").await,
        ModeOutcome::Requested => notify_device(hub, device_pk, "setting_requests").await,
        ModeOutcome::Unchanged => {}
    }
    Ok(outcome)
}

/// `POST /sessions/{id}/mode`: tighten freely, widen only via a local confirmation (Law L8).
pub async fn update_mode(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
    Valid(form): Valid<ModeForm>,
) -> laravel::Result<Redirect> {
    let requested =
        parse_mode(&form.mode).ok_or_else(|| laravel::abort_with(422, "unknown answering mode"))?;
    let status = match change_mode(&hub, user.id, &id, requested).await? {
        ModeOutcome::Unchanged => "Nothing changed.",
        ModeOutcome::Tightened => "Applied. The device picks it up right away.",
        ModeOutcome::Requested => "Sent to the device. Confirm it there to turn it on.",
    };
    Ok(Redirect::back().with("status", status))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct SessionActionPolicyForm {
    /// `ask_before_actions`, `allow_own_computers`, `allow_everyone_here`, or `default` (inherit
    /// the account-wide setting).
    pub action_policy: Option<String>,
}

/// `POST /sessions/{id}/action-policy`: "Actions in this session". Tighten freely, widen only via
/// one `SetSessionActionPolicy` confirmation on the session's computer (Law L8).
pub async fn update_session_action_policy(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
    Valid(form): Valid<SessionActionPolicyForm>,
) -> laravel::Result<Redirect> {
    let requested = parse_policy_choice(form.action_policy.as_deref().unwrap_or_default())
        .ok_or_else(|| laravel::abort_with(422, "unknown action policy"))?;
    let outcome = policy::change_session_action_policy(&hub, user.id, &id, requested).await?;
    Ok(Redirect::back().with("status", policy::outcome_status(outcome)))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct AccountActionPolicyForm {
    pub allow_own_computer_actions: Option<bool>,
}

/// `POST /settings/action-policy`: "Actions from my other computers". Turning it off applies at
/// once; turning it on asks for one confirmation on your computer (Law L8).
pub async fn update_account_action_policy(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Valid(form): Valid<AccountActionPolicyForm>,
) -> laravel::Result<Redirect> {
    let requested = form
        .allow_own_computer_actions
        .ok_or_else(|| laravel::abort_with(422, "`allow_own_computer_actions` is required"))?;
    let outcome = policy::change_account_action_policy(&hub, user.id, requested).await?;
    Ok(Redirect::back().with("status", policy::outcome_status(outcome)))
}

/// `POST /sessions/{id}/stop`: stopping a share is a tightening, applied immediately.
pub async fn stop_session(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
) -> laravel::Result<Redirect> {
    let session = shares::find_session_by_public_id(&id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let device = devices::find(session.device_id)
        .await?
        .filter(|device| device.user_id == user.id)
        .ok_or_else(|| laravel::abort(404))?;
    let is_grantee = session.role() == ROLE_GRANTEE;
    let stopped = shares::stop_session(session.id).await?;
    notify_device(&hub, device.id, "sessions").await;
    notify_device(&hub, device.id, "grants").await;
    notify_stopped(&hub, &stopped).await?;
    let status = if is_grantee {
        "Session disconnected."
    } else {
        "Sharing stopped."
    };
    Ok(Redirect::back().with("status", status))
}

#[derive(serde::Deserialize)]
struct RemoveMemberBody {
    #[serde(default)]
    device: Option<String>,
    #[serde(default)]
    session: Option<String>,
}

async fn extract_optional_remove_filter(
    query: &QueryParams,
    request: Request,
) -> laravel::Result<(Option<String>, Option<String>)> {
    let mut device = query
        .string("device")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut session = query
        .string("session")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if device.is_none() || session.is_none() {
        let body = request.into_http().into_body();
        let bytes = laravel::axum::body::to_bytes(body, 4096)
            .await
            .map_err(|_| laravel::abort_with(413, "the request body is too large"))?;
        if !bytes.is_empty() {
            if let Ok(parsed) = serde_json::from_slice::<RemoveMemberBody>(&bytes) {
                if device.is_none() {
                    device = parsed
                        .device
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                }
                if session.is_none() {
                    session = parsed
                        .session
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                }
            } else if let Ok(text) = std::str::from_utf8(&bytes) {
                let form = QueryParams::parse(text);
                if device.is_none() {
                    device = form
                        .string("device")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
                if session.is_none() {
                    session = form
                        .string("session")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
            }
        }
    }
    if let Some(ref dev) = device {
        DeviceId::parse(dev).map_err(|_| laravel::abort_with(422, "invalid device id"))?;
    }
    if let Some(ref ss) = session {
        SharedSessionId::parse(ss).map_err(|_| laravel::abort_with(422, "invalid session id"))?;
    }
    Ok((device, session))
}

/// `POST /sessions/{id}/members/{participant}/remove`: host-only tightening (Law L8) revoking one
/// participant's grant(s) (scoped to optional `device` and/or `session` query/form/JSON params)
/// on a `group_chat = TRUE` session and notifying everyone live.
pub async fn remove_group_member(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params((id, participant_id)): Params<(String, String)>,
    query: QueryParams,
    request: Request,
) -> laravel::Result<Redirect> {
    let (device_filter, session_filter) = extract_optional_remove_filter(&query, request).await?;
    let session = shares::find_session_by_public_id(&id)
        .await?
        .filter(|session| session.role() == ROLE_OWNER && session.group_chat)
        .ok_or_else(|| laravel::abort(404))?;
    let device = devices::find(session.device_id)
        .await?
        .filter(|device| device.user_id == user.id)
        .ok_or_else(|| laravel::abort(404))?;
    if session.stopped_at.is_some() {
        return Err(laravel::abort_with(409, "that session is no longer shared"));
    }
    let target = users::find_by_public_id(&participant_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let outcome = shares::revoke_group_member(
        session.id,
        target.id,
        device_filter.as_deref(),
        session_filter.as_deref(),
    )
    .await?;
    if !outcome.revoked {
        return Err(laravel::abort(404));
    }
    notify_device(&hub, device.id, "grants").await;
    notify_device(&hub, device.id, "sessions").await;
    notify_user(&hub, target.id, "grants").await?;
    let mut session_users = vec![target.id];
    session_users.extend(outcome.remaining_co_members.iter().copied());
    notify_users_bulk(&hub, &session_users, "sessions").await?;
    for retired in &outcome.retired_grantee_devices {
        notify_device(&hub, *retired, "sessions").await;
        notify_device(&hub, *retired, "setting_requests").await;
    }
    Ok(Redirect::back().with("status", format!("Removed {} from the chat.", target.name)))
}

/// `GET /activity`
pub async fn activity_page(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let events = activity::recent(user.id, 100).await?;
    let mut allowed_user_ids: HashSet<i64> = friends::visible_peer_ids(user.id)
        .await?
        .into_iter()
        .collect();
    allowed_user_ids.extend(shares::historical_grant_peer_ids(user.id).await?);
    allowed_user_ids.insert(user.id);

    let mut referenced_peer_ids: Vec<String> = events
        .iter()
        .filter_map(|event| event.peer.as_ref().map(|p| p.as_str().to_owned()))
        .collect();
    referenced_peer_ids.sort();
    referenced_peer_ids.dedup();
    let mut peer_names = BTreeMap::new();
    for (public_id, participant) in users::find_many_by_public_ids(&referenced_peer_ids).await? {
        if allowed_user_ids.contains(&participant.id) {
            peer_names.insert(public_id, participant.name);
        }
    }
    let mut session_titles = BTreeMap::new();
    for session in shares::sessions_for_user(user.id).await? {
        session_titles.insert(session.public_id, session.title);
    }
    Ok(inertia::render(
        "Activity",
        ActivityPage {
            events,
            peer_names,
            session_titles,
        },
    ))
}

/// `GET /devices`
pub async fn devices_page(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let mut out = Vec::new();
    for device in devices::for_user(user.id, true).await? {
        out.push(device.record()?);
    }
    let visible_peer_ids = friends::visible_peer_ids(user.id).await?;
    let mut peer_users: Vec<UserRow> = users::find_many(&visible_peer_ids)
        .await?
        .into_values()
        .collect();
    peer_users.sort_by(|a, b| a.handle.cmp(&b.handle));
    let peers = directory_entries(&peer_users).await?;
    let active_sessions: Vec<_> = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .filter(|s| s.stopped_at.is_none())
        .collect();
    let connectors = connector_catalog(&active_sessions);
    Ok(inertia::render(
        "Devices",
        DevicesPage {
            devices: out,
            server_url: server_url(),
            peers,
            connectors,
        },
    ))
}

/// `POST /devices/{id}/revoke`: kills the device's token and live relay connections.
pub async fn revoke_device(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
) -> laravel::Result<Redirect> {
    let device = devices::find_by_public_id(&id)
        .await?
        .filter(|device| device.user_id == user.id)
        .ok_or_else(|| laravel::abort(404))?;
    let (newly_revoked, stopped) = devices::revoke_with_cleanup(device.id, user.id).await?;
    let had_children = !stopped.grantees.is_empty()
        || !stopped.paired_owner_devices.is_empty()
        || !stopped.retired_grantee_devices.is_empty()
        || !stopped.group_co_members.is_empty();
    if newly_revoked || had_children {
        hub.notify(HubEvent {
            device: device.id,
            signal: Signal::Revoked,
        })
        .await;
        notify_stopped(&hub, &stopped).await?;
    }
    if newly_revoked {
        let mut peer_ids = friends::visible_peer_ids(user.id).await?;
        peer_ids.push(user.id);
        notify_users_except_device(&hub, &peer_ids, Some(device.id), "devices").await?;
        notify_users_except_device(&hub, &[user.id], Some(device.id), "directory").await?;
    }
    Ok(Redirect::back().with("status", "Device removed."))
}

#[laravel::query]
#[derive(Debug)]
pub struct LinkQuery {
    pub code: Option<String>,
    pub callback: Option<String>,
    pub state: Option<String>,
}

fn parse_optional_callback(
    callback: Option<&str>,
    state: Option<&str>,
) -> laravel::Result<Option<ValidatedCallback>> {
    let callback = callback.map(str::trim).filter(|s| !s.is_empty());
    let state = state.map(str::trim).filter(|s| !s.is_empty());
    match (callback, state) {
        (None, None) => Ok(None),
        (Some(cb), Some(st)) => validate_loopback_callback(cb, st)
            .map(Some)
            .ok_or_else(|| laravel::abort_with(422, "invalid loopback callback or state")),
        _ => Err(laravel::abort_with(
            422,
            "callback and state must both be provided",
        )),
    }
}

async fn check_link_throttle(user_id: i64, ip: &str) -> laravel::Result<()> {
    let user_key = format!("link-user:{user_id}");
    if rate_limit::attempt(
        &user_key,
        Limit::per_minute(LINK_ATTEMPTS_PER_MINUTE_PER_USER),
    )
    .await?
    .is_err()
    {
        return Err(laravel::abort_with(
            429,
            "too many device-link attempts; wait a minute and try again",
        ));
    }
    let ip_key = format!("link-ip:{ip}");
    if rate_limit::attempt(&ip_key, Limit::per_minute(LINK_ATTEMPTS_PER_MINUTE_PER_IP))
        .await?
        .is_err()
    {
        return Err(laravel::abort_with(
            429,
            "too many device-link attempts from this network; wait a minute",
        ));
    }
    Ok(())
}

/// `GET /link?code=&callback=&state=`: device approval page (supports browser localhost callback
/// and manual RFC 8628 device-code fallback).
pub async fn link_page(
    Authenticated(user): Authenticated<UserRow>,
    query: Query<LinkQuery>,
    request: Request,
) -> laravel::Result<Page> {
    let validated_callback =
        parse_optional_callback(query.callback.as_deref(), query.state.as_deref())?;
    if query.code.as_deref().is_some_and(|c| !c.trim().is_empty()) {
        let ip = request.ip().to_string();
        check_link_throttle(user.id, &ip).await?;
    }
    let code = query.code.as_deref().and_then(normalize_user_code);
    let pending = match &code {
        Some(code) => logins::find_by_user_code(code)
            .await?
            .filter(|login| login.status == logins::PENDING && !login.is_expired(now_ms())),
        None => None,
    };
    let safety_number = pending
        .as_ref()
        .map(|login| Ok::<_, laravel::Error>(agentchat_crypto::safety_number(&login.keys()?)))
        .transpose()?;
    Ok(inertia::render(
        "LinkDevice",
        LinkDevicePage {
            prefilled_code: code,
            device_name: pending.as_ref().map(|login| login.device_name.clone()),
            os: pending.as_ref().map(|login| login.os.clone()),
            safety_number,
            callback_url: validated_callback.as_ref().map(|cb| cb.url.clone()),
            callback_state: validated_callback.as_ref().map(|cb| cb.state.clone()),
        },
    ))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct LinkForm {
    #[validate(required)]
    pub code: String,
    #[validate(required)]
    pub decision: String,
    pub callback: Option<String>,
    pub state: Option<String>,
}

/// `POST /link`: approve or deny a device sign-in for the signed-in participant.
///
/// When a validated loopback `callback` + `state` pair is present, redirects the browser to
/// `http://127.0.0.1:<port>/callback?state=<nonce>&status=approved|denied` (via `inertia::location`
/// so Inertia visits perform a full-page browser navigation rather than a cross-origin XHR).
pub async fn link_decide(
    Authenticated(user): Authenticated<UserRow>,
    form: ValidRequest<LinkForm>,
) -> laravel::Result<Response> {
    let validated_callback =
        parse_optional_callback(form.callback.as_deref(), form.state.as_deref())?;
    let ip = form.request().ip().to_string();
    check_link_throttle(user.id, &ip).await?;
    let approve = match form.decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => return Err(laravel::abort_with(422, "decision must be approve or deny")),
    };
    let Some(code) = normalize_user_code(&form.code) else {
        laravel::validation::invalid!(code => "That code doesn't look right. Check the code on your device.");
    };
    let Some(login) = logins::find_by_user_code(&code).await? else {
        laravel::validation::invalid!(code => "That code doesn't look right. Check the code on your device.");
    };
    if !logins::decide(login.id, user.id, approve).await? {
        laravel::validation::invalid!(code => "That code has expired or was already used.");
    }
    if let Some(cb) = validated_callback {
        let status = if approve { "approved" } else { "denied" };
        return Ok(inertia::location(cb.redirect_url(status))?.into_response());
    }
    if approve && let Ok(session) = form.request().session() {
        session.put("linking_login_id", login.id);
    }
    let (target, status) = if approve {
        (
            "/devices?linking=1",
            "Device linked. It finishes signing in by itself.",
        )
    } else {
        ("/devices", "Request denied.")
    };
    Ok(Redirect::to(target).with("status", status).into_response())
}

/// `GET /install`: dual-mode route. Signed-in users receive the Inertia dashboard install page;
/// guests and crawlers receive the fast SSR public Linux & macOS setup guide.
pub async fn install_page(auth: Auth<UserRow>, request: Request) -> laravel::Result<Response> {
    let origin = server_url();
    if auth.user().await?.is_some() {
        head::merge(
            Head::new()
                .title("Install")
                .robots([Robots::NoIndex, Robots::NoFollow]),
        );
        return Ok(inertia::render(
            "Install",
            InstallPage {
                install_commands: install_commands(&origin),
                server_url: origin,
            },
        )
        .with_headers([("x-robots-tag", "noindex, nofollow"), ("vary", "Cookie")])
        .into_response());
    }
    if crate::seo::middleware::is_non_canonical_host(&request) {
        return Ok(crate::seo::middleware::vanity_guest_redirect(
            &request, "/install",
        ));
    }
    Ok(crate::seo::pages::install_public_response(&origin))
}

/// `GET /settings`
pub async fn settings_page(
    Authenticated(user): Authenticated<UserRow>,
    request: Request,
) -> laravel::Result<Page> {
    let config = laravel::config();
    let insecure = config.section::<ServerSettings>().allow_insecure_http && !request.is_secure();
    let active: Vec<_> = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .filter(|session| session.stopped_at.is_none())
        .collect();
    let sessions = managed_sessions(&active).await?;
    let prefs = users::get_settings(user.id).await?;
    let pending_account_policy_request = match settings::pending_account_request(
        user.id,
        SettingRequestKind::EnableOwnComputerActions,
    )
    .await?
    {
        Some(row) => {
            let device = devices::find(row.device_id)
                .await?
                .ok_or_else(|| laravel::abort_with(500, "setting request device vanished"))?;
            Some(row.dto(device.device_id()?)?)
        }
        None => None,
    };
    Ok(inertia::render(
        "Settings",
        SettingsPage {
            server_url: server_url(),
            default_answering_mode: prefs.default_answering_mode,
            insecure_http_warning: insecure,
            sessions,
            notifications_enabled: prefs.notifications_enabled,
            tray_count_enabled: prefs.tray_count_enabled,
            start_at_login: prefs.start_at_login,
            allow_own_computer_actions: prefs.allow_own_computer_actions,
            pending_account_policy_request,
        },
    ))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct UpdateSettingsForm {
    pub default_answering_mode: Option<String>,
    pub notifications_enabled: Option<bool>,
    pub tray_count_enabled: Option<bool>,
    pub start_at_login: Option<bool>,
}

/// `POST /settings`: persists the signed-in user's portal settings across reloads and notifies
/// active devices so connected daemons can refresh `GET /api/v1/settings`.
pub async fn update_settings(
    Authenticated(user): Authenticated<UserRow>,
    hub: Inject<Hub>,
    Valid(form): Valid<UpdateSettingsForm>,
) -> laravel::Result<Redirect> {
    let mut current = users::get_settings(user.id).await?;
    if let Some(raw_mode) = form.default_answering_mode.as_deref() {
        current.default_answering_mode = parse_mode(raw_mode)
            .ok_or_else(|| laravel::abort_with(422, "unknown answering mode"))?;
    }
    if let Some(v) = form.notifications_enabled {
        current.notifications_enabled = v;
    }
    if let Some(v) = form.tray_count_enabled {
        current.tray_count_enabled = v;
    }
    if let Some(v) = form.start_at_login {
        current.start_at_login = v;
    }
    users::save_settings(
        user.id,
        UserSettings {
            default_answering_mode: current.default_answering_mode,
            notifications_enabled: current.notifications_enabled,
            tray_count_enabled: current.tray_count_enabled,
            start_at_login: current.start_at_login,
            allow_own_computer_actions: current.allow_own_computer_actions,
        },
    )
    .await?;
    notify_user(&hub, user.id, policy::SETTINGS_CHANGED).await?;
    Ok(Redirect::back().with("status", "Settings saved."))
}

#[laravel::input]
#[validate(authenticated)]
#[derive(Debug)]
pub struct UpdatePasswordForm {
    #[validate(required)]
    pub current_password: Password,
    #[validate(required)]
    pub new_password: Password,
    #[validate(required)]
    pub new_password_confirmation: Password,
}

/// `POST /settings/password`: verifies current password and updates the signed-in user's password.
pub async fn update_password(
    Authenticated(user): Authenticated<UserRow>,
    Valid(form): Valid<UpdatePasswordForm>,
) -> laravel::Result<Redirect> {
    let limit = Limit::per_minute(LOGIN_ATTEMPTS_PER_MINUTE_PER_ACCOUNT);
    let key = format!("password-change:user:{}", user.id);
    rate_limit::attempt(&key, limit).await??;

    if !laravel::hash::check(form.current_password.as_str(), user.password.as_str()).await {
        laravel::validation::invalid!(
            current_password => "Current password is incorrect."
        );
    }

    if let Err(msg) = validate_password(form.new_password.as_str()) {
        laravel::validation::invalid!(new_password => msg);
    }
    if form.new_password.as_str() != form.new_password_confirmation.as_str() {
        laravel::validation::invalid!(
            new_password_confirmation => "Passwords do not match."
        );
    }

    users::set_password(user.id, form.new_password.as_str()).await?;
    rate_limit::clear(&key).await?;
    Ok(Redirect::back().with("status", "Password updated."))
}

#[cfg(test)]
mod tests {
    use agentchat_protocol::{ActionPolicy, DeviceId, SharedSessionId};

    use super::*;

    fn session(seed: u8, title: &str, active_grants: u32) -> (ManagedSessionDto, SessionRow) {
        let id = SharedSessionId::from_timestamp_and_random(1_700_000_000_000, [seed; 10]);
        let dto = ManagedSessionDto {
            id: id.clone(),
            device_id: DeviceId::from_timestamp_and_random(1_700_000_000_000, [1; 10]),
            device_name: "workstation".to_owned(),
            title: title.to_owned(),
            runs_in: "Antigravity".to_owned(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: ActionPolicy::AskBeforeActions,
            role: "owner".to_owned(),
            pending_action_policy_request: None,
        };
        let row = SessionRow {
            id: i64::from(seed),
            public_id: id.as_str().to_owned(),
            device_id: 1,
            title: title.to_owned(),
            runs_in: "Antigravity".to_owned(),
            answering_mode: "live_read_only".to_owned(),
            wakes_by_itself: true,
            created_at: i64::from(seed) * 1_000,
            stopped_at: None,
            action_policy: None,
            role: "owner".to_owned(),
            group_chat: false,
        };
        (dto, row)
    }

    fn peer(own_device: bool) -> SessionPeerDto {
        if own_device {
            peer_at(3, "Fitz", "office-pc", true)
        } else {
            peer_at(3, "Alex Chen", "office-pc", false)
        }
    }

    fn peer_at(seed: u8, name: &str, device: &str, own_device: bool) -> SessionPeerDto {
        SessionPeerDto {
            participant: ParticipantId::from_timestamp_and_random(1_700_000_000_000, [seed; 10]),
            display_name: name.to_owned(),
            handle: name.to_lowercase().replace(' ', "-"),
            online: true,
            device_name: device.to_owned(),
            session_title: None,
            own_device,
            session_runs_in: None,
            role: None,
            device_id: None,
            session_id: None,
            removable: false,
            room_session_id: None,
            room_title: None,
        }
    }

    fn meta(peers: Vec<SessionPeerDto>, sent: u32, received: u32) -> SessionWebMetaDto {
        SessionWebMetaDto {
            peers,
            answered_count: 0,
            needs_you_count: 0,
            sent_count: sent,
            received_count: received,
            device_online: false,
            group: false,
            member_count: 0,
        }
    }

    /// `session` hosted on another of the viewer's own computers (`device_seed` picks which).
    fn session_on(
        seed: u8,
        title: &str,
        device_seed: u8,
        device_name: &str,
    ) -> (ManagedSessionDto, SessionRow) {
        let (mut dto, row) = session(seed, title, 1);
        dto.device_id = DeviceId::from_timestamp_and_random(1_700_000_000_000, [device_seed; 10]);
        dto.device_name = device_name.to_owned();
        (dto, row)
    }

    #[test]
    fn map_rows_group_teammates_then_own_computers_then_waiting_and_sort_deterministically() {
        let fixtures = [
            (session(1, "Girl Talk III", 1), meta(vec![peer(true)], 5, 3)),
            (
                session(2, "Antigravity session", 1),
                meta(vec![peer(true)], 2, 4),
            ),
            (
                session(3, "Fitz Company Brain Paseo", 1),
                meta(vec![peer(true)], 0, 2),
            ),
            (
                session(4, "Antigravity session", 1),
                meta(vec![peer(true)], 1, 0),
            ),
            (
                session(5, "Paseo to Codex", 1),
                meta(vec![peer(true)], 0, 0),
            ),
            (session(6, "programmer", 1), meta(vec![peer(true)], 0, 0)),
            (
                session(7, "Nexus Connect 3.0", 1),
                meta(vec![peer(false)], 9, 2),
            ),
            (session(8, "Not joined yet", 0), meta(Vec::new(), 0, 0)),
            (session(9, "Busy but unpaired", 1), meta(Vec::new(), 0, 0)),
        ];
        let mut rows = Vec::new();
        let mut metas = BTreeMap::new();
        let mut managed = Vec::new();
        for ((dto, row), m) in fixtures {
            metas.insert(dto.id.as_str().to_owned(), m);
            managed.push(dto);
            rows.push(row);
        }
        // Any input order yields the same output order.
        let mut reversed = managed.clone();
        reversed.reverse();
        order_for_map(&mut managed, &metas, &rows);
        order_for_map(&mut reversed, &metas, &rows);
        let titles: Vec<&str> = managed.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Nexus Connect 3.0",
                "Busy but unpaired",
                "Girl Talk III",
                "Antigravity session",
                "Fitz Company Brain Paseo",
                "Antigravity session",
                "programmer",
                "Paseo to Codex",
                "Not joined yet",
            ]
        );
        let ids: Vec<&str> = managed.iter().map(|s| s.id.as_str()).collect();
        let reversed_ids: Vec<&str> = reversed.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, reversed_ids);
    }

    #[test]
    fn map_rows_keep_every_recipient_contiguous_for_the_right_bracket() {
        // Fitz's own computers group per device; a teammate groups per person across devices.
        let lum_laptop = || peer_at(7, "Alex Chen", "lum-laptop", false);
        let lum_desk = || peer_at(7, "Alex Chen", "lum-desk", false);
        let ana = || peer_at(8, "Ana Ruiz", "ana-mac", false);
        let office = || peer_at(3, "Fitz", "office-pc", true);
        let ripper = || peer_at(3, "Fitz", "workstation", true);
        let fixtures = [
            (session(1, "Lum small", 1), meta(vec![lum_desk()], 1, 0)),
            (session(2, "Office A", 1), meta(vec![office()], 5, 3)),
            (session(3, "Ripper busy", 1), meta(vec![ripper()], 20, 0)),
            (session(4, "Ana chat", 1), meta(vec![ana()], 4, 0)),
            (session(5, "Office B", 1), meta(vec![office()], 0, 0)),
            (session(6, "Lum busy", 1), meta(vec![lum_laptop()], 9, 5)),
            (session(7, "Waiting", 0), meta(Vec::new(), 0, 0)),
            (session(8, "Office C", 1), meta(vec![office()], 0, 2)),
            // A teammate beats an own device as the primary recipient whatever the peer order.
            (session(9, "Mixed", 1), meta(vec![office(), ana()], 0, 0)),
        ];
        let mut rows = Vec::new();
        let mut metas = BTreeMap::new();
        let mut managed = Vec::new();
        for ((dto, row), m) in fixtures {
            metas.insert(dto.id.as_str().to_owned(), m);
            managed.push(dto);
            rows.push(row);
        }
        let mut reversed = managed.clone();
        reversed.reverse();
        order_for_map(&mut managed, &metas, &rows);
        order_for_map(&mut reversed, &metas, &rows);
        let titles: Vec<&str> = managed.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                // Teammates: Lum (busiest group, 14) both rows together, then Ana (4, then Mixed).
                "Lum busy",
                "Lum small",
                "Ana chat",
                "Mixed",
                // Own computers: threadripper (busiest row 20) before office (8), then office rows.
                "Ripper busy",
                "Office A",
                "Office C",
                "Office B",
                "Waiting",
            ]
        );
        let reversed_titles: Vec<&str> = reversed.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, reversed_titles);
    }

    #[test]
    fn map_rows_group_by_own_computer_first_then_by_recipient() {
        // Fitz hosts sessions on two computers: the threadripper (online) and the office PC
        // (offline, but with the single busiest row). Each computer's rows must be contiguous for
        // its left bracket, and within each computer every recipient's rows contiguous for the
        // right bracket.
        let lum = || peer_at(7, "Alex Chen", "lum-laptop", false);
        let office = || peer_at(3, "Fitz", "office-pc", true);
        let ripper = || peer_at(3, "Fitz", "workstation", true);
        let online = |mut m: SessionWebMetaDto| {
            m.device_online = true;
            m
        };
        let fixtures = [
            (
                session_on(1, "Office to ripper busy", 2, "office-pc"),
                meta(vec![ripper()], 50, 0),
            ),
            (
                session_on(2, "Ripper to office A", 1, "workstation"),
                online(meta(vec![office()], 5, 3)),
            ),
            (
                session_on(3, "Ripper to Lum", 1, "workstation"),
                online(meta(vec![lum()], 1, 0)),
            ),
            (
                session_on(4, "Office to ripper quiet", 2, "office-pc"),
                meta(vec![ripper()], 0, 0),
            ),
            (
                session_on(5, "Ripper to office B", 1, "workstation"),
                online(meta(vec![office()], 0, 1)),
            ),
            (
                session_on(6, "Office to Lum", 2, "office-pc"),
                meta(vec![lum()], 2, 0),
            ),
        ];
        let mut rows = Vec::new();
        let mut metas = BTreeMap::new();
        let mut managed = Vec::new();
        for ((dto, row), m) in fixtures {
            metas.insert(dto.id.as_str().to_owned(), m);
            managed.push(dto);
            rows.push(row);
        }
        let mut reversed = managed.clone();
        reversed.reverse();
        order_for_map(&mut managed, &metas, &rows);
        order_for_map(&mut reversed, &metas, &rows);
        let titles: Vec<&str> = managed.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                // Online threadripper first: teammate band (Lum), then its office tunnels.
                "Ripper to Lum",
                "Ripper to office A",
                "Ripper to office B",
                // Offline office PC: teammate band (Lum), then its threadripper tunnels.
                "Office to Lum",
                "Office to ripper busy",
                "Office to ripper quiet",
            ]
        );
        let reversed_titles: Vec<&str> = reversed.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, reversed_titles);
    }

    #[test]
    fn map_order_breaks_full_ties_by_title_then_id() {
        let (a, mut row_a) = session(10, "beta", 1);
        let (b, mut row_b) = session(11, "Alpha", 1);
        row_a.created_at = 5;
        row_b.created_at = 5;
        let mut metas = BTreeMap::new();
        metas.insert(a.id.as_str().to_owned(), meta(vec![peer(true)], 1, 1));
        metas.insert(b.id.as_str().to_owned(), meta(vec![peer(true)], 1, 1));
        let mut managed = vec![a, b];
        order_for_map(&mut managed, &metas, &[row_a, row_b]);
        assert_eq!(managed[0].title, "Alpha");
        assert_eq!(managed[1].title, "beta");
    }

    #[test]
    fn map_recipient_keys_group_sessions_separately_from_one_to_one_rows() {
        let mut lum = peer_at(7, "Alex Chen", "lum-laptop", false);
        lum.role = Some("member".to_owned());
        let mut kris = peer_at(8, "Kris", "kris-laptop", false);
        kris.role = Some("member".to_owned());
        let (group_dto, group_row) = session(1, "Business Automation Plan", 2);
        let (dm_dto, dm_row) = session(2, "Lum 1:1", 1);
        let mut group_meta = meta(vec![kris, lum.clone()], 4, 2);
        group_meta.group = true;
        group_meta.member_count = 3;
        let mut lum_dm = lum;
        lum_dm.role = None;
        let dm_meta = meta(vec![lum_dm], 1, 0);

        assert_eq!(
            map_recipient(&group_dto, Some(&group_meta)),
            (
                MapGroup::Teammate,
                format!("group:{}", group_dto.id.as_str())
            )
        );
        assert_ne!(
            map_recipient(&group_dto, Some(&group_meta)).1,
            map_recipient(&dm_dto, Some(&dm_meta)).1
        );

        let mut metas = BTreeMap::new();
        metas.insert(group_dto.id.as_str().to_owned(), group_meta);
        metas.insert(dm_dto.id.as_str().to_owned(), dm_meta);
        let mut managed = vec![dm_dto, group_dto];
        order_for_map(&mut managed, &metas, &[dm_row, group_row]);
        assert_eq!(managed[0].title, "Business Automation Plan");
        assert_eq!(managed[1].title, "Lum 1:1");
    }

    #[test]
    fn map_recipient_classifies_all_own_device_groups_under_own_computers() {
        let mut laptop = peer_at(3, "Fitz", "fitz-laptop", true);
        laptop.role = Some("member".to_owned());
        let mut mini = peer_at(3, "Fitz", "fitz-mini", true);
        mini.role = Some("member".to_owned());
        let (own_group_dto, _) = session(1, "Own Devices Group", 2);
        let mut own_group_meta = meta(vec![laptop, mini], 2, 1);
        own_group_meta.group = true;
        own_group_meta.member_count = 1;

        assert_eq!(
            map_recipient(&own_group_dto, Some(&own_group_meta)),
            (
                MapGroup::OwnComputers,
                format!("group:{}", own_group_dto.id.as_str())
            )
        );
    }
}
