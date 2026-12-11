//! Inertia dashboard pages. Every page's props are a frozen `agentchat_server_contract::web` DTO,
//! so the React views (typed by the generated `contracts.d.ts`) hold zero business logic and can
//! be swapped for Round-2 UI winners without touching this module.

use std::collections::{BTreeMap, HashSet};

use agentchat_protocol::{AnsweringMode, ParticipantId};
use agentchat_server_contract::SettingRequestKind;
use agentchat_server_contract::web::{
    ActivityPage, ConnectorInfoDto, DashboardPage, DevicesPage, InstallPage, LinkDevicePage,
    ManagedSessionDto, PeoplePage, SessionPeerDto, SessionWebMetaDto, SessionsPage, SettingsPage,
};
use laravel::auth::{Auth, Authenticated};
use laravel::container::Inject;
use laravel::hash::Password;
use laravel::inertia::{self, Page};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::ValidRequest;

use crate::config::ServerSettings;
use crate::domain::callback::{ValidatedCallback, validate_loopback_callback};
use crate::domain::limits::{
    LINK_ATTEMPTS_PER_MINUTE_PER_IP, LINK_ATTEMPTS_PER_MINUTE_PER_USER,
    LOGIN_ATTEMPTS_PER_MINUTE_PER_ACCOUNT, LOGIN_ATTEMPTS_PER_MINUTE_PER_IP, MAX_PASSWORD_LEN,
    MIN_PASSWORD_LEN, REGISTER_ATTEMPTS_PER_MINUTE_PER_IP,
};
use crate::domain::secrets::normalize_user_code;
use crate::domain::settings::{
    ModeChange, ROLE_GRANTEE, classify_mode_change, parse_mode, parse_policy_choice,
};
use crate::domain::{clean_label, is_valid_email, is_valid_handle, now_ms};
use crate::http::handlers::api::friends::{
    check_friend_request_throttle, load_friends_overview, normalize_handle_input,
};
use crate::http::handlers::api::policy;
use crate::http::handlers::api::sync::{WidenModePayload, managed_sessions, notify_stopped};
use crate::http::support::{directory_entry, install_commands, notify_device, server_url};
use crate::relay::hub::{Hub, HubEvent, Signal};
use crate::store::friends::FriendRequestOutcome;
use crate::store::settings::MODE_KINDS;
use crate::store::shares::SessionRow;
use crate::store::users::{UserRow, UserSettings};
use crate::store::{activity, devices, friends, logins, settings, shares, users};

const CONNECTOR_CATALOG: [(&str, &str); 17] = [
    ("amp", "Amp"),
    ("antigravity", "Antigravity"),
    ("claude-code", "Claude Code"),
    ("codex", "Codex"),
    ("copilot", "Copilot"),
    ("crush", "Crush"),
    ("cursor", "Cursor / Grok Build"),
    ("gemini-cli", "Gemini CLI"),
    ("goose", "Goose"),
    ("grok", "Grok"),
    ("herdr", "Herdr"),
    ("opencode", "OpenCode"),
    ("paseo", "Paseo"),
    ("pi", "Pi"),
    ("t3code", "T3 Code"),
    ("windsurf", "Windsurf"),
    ("zed", "Zed"),
];

fn normalize_tool_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace([' ', '_'], "-")
}

fn connector_catalog(active_sessions: &[SessionRow]) -> Vec<ConnectorInfoDto> {
    let active: HashSet<String> = active_sessions
        .iter()
        .map(|s| normalize_tool_key(&s.runs_in))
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

/// Batched web map metadata for a slice of the viewer's sessions in constant query count (zero
/// N+1): peers on BOTH ends of every tunnel (owner side and paired grantee side, with device names
/// and own-device flags), viewer-relative `sent` / `received` traffic, and answered / needs-you
/// counts.
async fn session_web_meta(
    viewer_user_id: i64,
    active: &[SessionRow],
    managed: &[ManagedSessionDto],
) -> laravel::Result<BTreeMap<String, SessionWebMetaDto>> {
    if active.is_empty() {
        return Ok(BTreeMap::new());
    }
    let now = now_ms();
    let session_ids: Vec<i64> = active.iter().map(|s| s.id).collect();
    let peers_by_session = shares::session_peers(active).await?;
    let counts_by_session = activity::counts_for_sessions(&session_ids).await?;
    let traffic_by_session = activity::session_traffic_counts(viewer_user_id).await?;

    let pending_ids: HashSet<&str> = managed
        .iter()
        .filter(|s| {
            s.pending_widening_request.is_some() || s.pending_action_policy_request.is_some()
        })
        .map(|s| s.id.as_str())
        .collect();

    let mut out = BTreeMap::new();
    for session in active {
        let mut peers = Vec::new();
        if let Some(rows) = peers_by_session.get(&session.id) {
            for row in rows {
                if let Ok(participant) = ParticipantId::parse(&row.user_public_id) {
                    peers.push(SessionPeerDto {
                        participant,
                        display_name: row.display_name.clone(),
                        handle: row.handle.clone(),
                        online: row.online(now),
                        device_name: row.device_name.clone().unwrap_or_default(),
                        session_title: row.session_title.clone(),
                        own_device: row.user_id == viewer_user_id,
                    });
                }
            }
        }
        let counts = counts_by_session
            .get(&session.id)
            .copied()
            .unwrap_or_default();
        let traffic = traffic_by_session
            .get(&session.id)
            .copied()
            .unwrap_or_default();
        let extra_pending = u32::from(pending_ids.contains(session.public_id.as_str()));
        out.insert(
            session.public_id.clone(),
            SessionWebMetaDto {
                peers,
                answered_count: counts.answered,
                needs_you_count: counts.needs_you.saturating_add(extra_pending),
                sent_count: traffic.sent,
                received_count: traffic.received,
            },
        );
    }
    Ok(out)
}

/// `GET /login`
#[laravel::auth::page(login)]
pub async fn show_login() -> Page {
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

/// `POST /login` (5 failed attempts/min per canonical account identity + 20/min per source IP).
pub async fn login(
    auth: Auth<UserRow>,
    form: ValidRequest<LoginForm>,
) -> laravel::Result<Redirect> {
    let ip = form.request().ip();
    let ip_limit = Limit::per_minute(LOGIN_ATTEMPTS_PER_MINUTE_PER_IP);
    let ip_key = format!("login:ip:{ip}");
    rate_limit::check(&ip_key, ip_limit).await??;

    let normalized = form.email.trim().to_lowercase();
    let identity = match users::find_for_login(&normalized).await? {
        Some(user) => format!("user:{}", user.id),
        None => format!("raw:{normalized}"),
    };
    let account_limit = Limit::per_minute(LOGIN_ATTEMPTS_PER_MINUTE_PER_ACCOUNT);
    let account_key = format!("login:account:{identity}");
    rate_limit::check(&account_key, account_limit).await??;

    if let Err(error) = auth.attempt(&normalized, &form.password).await {
        rate_limit::hit(&account_key, account_limit).await?;
        rate_limit::hit(&ip_key, ip_limit).await?;
        return Err(error);
    }
    rate_limit::clear(&account_key).await?;
    Ok(Redirect::intended(dashboard, ()))
}

/// `GET /register`
pub async fn show_register() -> Page {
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
    let password_len = form.password.as_str().chars().count();
    if password_len < MIN_PASSWORD_LEN {
        laravel::validation::invalid!(
            password => "Password must be at least 12 characters."
        );
    }
    if password_len > MAX_PASSWORD_LEN {
        laravel::validation::invalid!(
            password => "Password must be 128 characters or fewer."
        );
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
    Ok(Redirect::intended(dashboard, ()))
}

/// `POST /logout`
pub async fn logout(auth: Auth<UserRow>) -> laravel::Result<Redirect> {
    auth.logout().await?;
    Ok(Redirect::to("/login"))
}

/// `GET /`
#[laravel::auth::page(home)]
pub async fn dashboard(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let now = now_ms();
    let active: Vec<_> = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .filter(|s| s.stopped_at.is_none())
        .collect();
    let active_sessions = active.len();
    let managed = managed_sessions(&active).await?;
    let session_meta = session_web_meta(user.id, &active, &managed).await?;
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
        },
    ))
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
    let mut friend_ids = Vec::new();
    let mut participants = Vec::with_capacity(visible_users.len());
    for entry_user in &visible_users {
        if accepted_set.contains(&entry_user.id) {
            friend_ids.push(entry_user.public_id.clone());
        }
        participants.push(directory_entry(entry_user).await?);
    }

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
    Params(raw_handle): Params<String>,
) -> laravel::Result<Redirect> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend request not found"));
    };
    if !friends::accept(user.id, other.id).await? {
        return Err(laravel::abort_with(404, "friend request not found"));
    }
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
    Params(raw_handle): Params<String>,
) -> laravel::Result<Redirect> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend not found"));
    };
    if !friends::remove(user.id, other.id).await? {
        return Err(laravel::abort_with(404, "friend not found"));
    }
    Ok(Redirect::back().with("status", format!("Removed @{} from friends.", other.handle)))
}

/// `GET /sessions`
pub async fn sessions(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let active: Vec<_> = shares::sessions_for_user(user.id)
        .await?
        .into_iter()
        .filter(|session| session.stopped_at.is_none())
        .collect();
    let out = managed_sessions(&active).await?;
    let session_meta = session_web_meta(user.id, &active, &out).await?;
    Ok(inertia::render(
        "Sessions",
        SessionsPage {
            sessions: out,
            user_name: user.name,
            session_meta,
            server_url: server_url(),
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

/// Applies a dashboard answering-mode change for a session owned by `user_id`.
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
    let session = shares::find_session_by_public_id(session_public_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let device = devices::find(session.device_id)
        .await?
        .filter(|device| device.user_id == user_id)
        .ok_or_else(|| laravel::abort(404))?;
    if session.stopped_at.is_some() {
        return Err(laravel::abort_with(409, "that session is no longer shared"));
    }
    let current = session.mode()?;
    match classify_mode_change(current, requested) {
        ModeChange::Unchanged => Ok(ModeOutcome::Unchanged),
        ModeChange::Tighten => {
            shares::set_session_mode(session.id, requested).await?;
            settings::expire_pending_for_session_kinds(session.id, &MODE_KINDS).await?;
            notify_device(hub, device.id, "sessions").await;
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
                device.id,
                Some(session.id),
                SettingRequestKind::WidenAnsweringMode,
                &payload,
            )
            .await?;
            notify_device(hub, device.id, "setting_requests").await;
            Ok(ModeOutcome::Requested)
        }
    }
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
    settings::expire_pending_for_session(session.id).await?;
    notify_device(&hub, device.id, "sessions").await;
    notify_stopped(&hub, &stopped).await?;
    let status = if is_grantee {
        "Session disconnected."
    } else {
        "Sharing stopped."
    };
    Ok(Redirect::back().with("status", status))
}

/// `GET /activity`
pub async fn activity_page(Authenticated(user): Authenticated<UserRow>) -> laravel::Result<Page> {
    let events = activity::recent(user.id, 100).await?;
    let mut referenced_peer_ids: Vec<String> = events
        .iter()
        .filter_map(|event| event.peer.as_ref().map(|p| p.as_str().to_owned()))
        .collect();
    referenced_peer_ids.sort();
    referenced_peer_ids.dedup();
    let mut peer_names = BTreeMap::new();
    for (public_id, participant) in users::find_many_by_public_ids(&referenced_peer_ids).await? {
        peer_names.insert(public_id, participant.name);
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
    let mut peers = Vec::with_capacity(peer_users.len());
    for entry_user in &peer_users {
        peers.push(directory_entry(entry_user).await?);
    }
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
    if devices::revoke(device.id, user.id).await? {
        let stopped = shares::stop_all_for_device(device.id).await?;
        settings::expire_pending_for_device(device.id).await?;
        hub.notify(HubEvent {
            device: device.id,
            signal: Signal::Revoked,
        })
        .await;
        notify_stopped(&hub, &stopped).await?;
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

/// `GET /install`
pub async fn install_page(Authenticated(_user): Authenticated<UserRow>) -> Page {
    let origin = server_url();
    inertia::render(
        "Install",
        InstallPage {
            install_commands: install_commands(&origin),
            server_url: origin,
        },
    )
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

/// `POST /settings`: persists the signed-in user's portal settings across reloads.
pub async fn update_settings(
    Authenticated(user): Authenticated<UserRow>,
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
    rate_limit::check(&key, limit).await??;

    if !laravel::hash::check(form.current_password.as_str(), user.password.as_str()).await {
        rate_limit::hit(&key, limit).await?;
        laravel::validation::invalid!(
            current_password => "Current password is incorrect."
        );
    }

    let password_len = form.new_password.as_str().chars().count();
    if password_len < MIN_PASSWORD_LEN {
        laravel::validation::invalid!(
            new_password => "Password must be at least 12 characters."
        );
    }
    if password_len > MAX_PASSWORD_LEN {
        laravel::validation::invalid!(
            new_password => "Password must be 128 characters or fewer."
        );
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
