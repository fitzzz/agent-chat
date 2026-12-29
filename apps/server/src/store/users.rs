//! Participants (`users`).

use std::collections::HashMap;

use agentchat_protocol::{AnsweringMode, ParticipantId};
use agentchat_server_contract::UserSettingsDto;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::hash::{self, PasswordHash};

use crate::domain::settings::{
    DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS, DEFAULT_ANSWERING_MODE, mode_str, parse_mode,
};
use crate::domain::{new_participant_id, now_ms};

/// A participant, as the web session guard and the directory see them.
#[derive(Clone, Debug, db::FromRow)]
pub struct UserRow {
    pub id: i64,
    pub public_id: String,
    pub handle: String,
    pub name: String,
    pub email: String,
    pub password: PasswordHash,
    pub created_at: i64,
}

impl UserRow {
    /// The participant's public `pt_` identifier.
    pub fn participant(&self) -> laravel::Result<ParticipantId> {
        ParticipantId::parse(&self.public_id).map_err(|_| super::corrupt("participant id"))
    }
}

impl Authenticatable for UserRow {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        Some(&self.password)
    }

    /// "Remember me" cookies are disabled: no raw remember token is ever stored (Law L7).
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// The web session guard's user provider (dashboard logins by email or handle).
#[derive(Debug)]
pub struct Users;

impl UserProvider for Users {
    type User = UserRow;

    async fn find(&self, id: &i64) -> laravel::Result<Option<UserRow>> {
        find(*id).await
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<UserRow>> {
        find_for_login(login).await
    }

    async fn update_password(
        &self,
        user: &UserRow,
        password: &PasswordHash,
    ) -> laravel::Result<()> {
        let id = user.id;
        db::query!("UPDATE users SET password = {password} WHERE id = {id}")
            .update()
            .await?;
        Ok(())
    }

    async fn update_remember_token(&self, _user: &UserRow, _token: &str) -> laravel::Result<()> {
        Ok(())
    }
}

/// Finds a participant by primary key.
pub async fn find(id: i64) -> laravel::Result<Option<UserRow>> {
    db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users WHERE id = {id}"
    )
    .select_one_as()
    .await
}

/// Finds a batch of participants by primary key in one query.
pub async fn find_many(ids: &[i64]) -> laravel::Result<HashMap<i64, UserRow>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE id IN ({...ids})"
    )
    .select_as::<UserRow>()
    .await?;
    Ok(rows.into_iter().map(|row| (row.id, row)).collect())
}

/// Persisted coarse web-portal preferences for one participant (Law L7: zero plaintext/secrets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSettings {
    pub default_answering_mode: AnsweringMode,
    pub notifications_enabled: bool,
    pub tray_count_enabled: bool,
    pub start_at_login: bool,
    /// "Actions from my other computers" (OFF by default; widening waits for a local ack).
    pub allow_own_computer_actions: bool,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            default_answering_mode: DEFAULT_ANSWERING_MODE,
            notifications_enabled: true,
            tray_count_enabled: true,
            start_at_login: true,
            allow_own_computer_actions: DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS,
        }
    }
}

impl UserSettings {
    /// The device-API view of these settings.
    #[must_use]
    pub const fn dto(&self) -> UserSettingsDto {
        UserSettingsDto {
            default_answering_mode: self.default_answering_mode,
            allow_own_computer_actions: self.allow_own_computer_actions,
            notifications_enabled: self.notifications_enabled,
            tray_count_enabled: self.tray_count_enabled,
            start_at_login: self.start_at_login,
        }
    }
}

#[derive(Debug, db::FromRow)]
struct UserSettingsRow {
    default_answering_mode: String,
    notifications_enabled: bool,
    tray_count_enabled: bool,
    start_at_login: bool,
    allow_own_computer_actions: bool,
}

#[derive(Debug, db::FromRow)]
struct UserActionDefaultRow {
    user_id: i64,
    allow_own_computer_actions: bool,
}

/// Loads a participant's persisted settings, returning defaults if none have been saved yet.
pub async fn get_settings(user_id: i64) -> laravel::Result<UserSettings> {
    let row = db::query!(
        "SELECT default_answering_mode, notifications_enabled, tray_count_enabled, \
         start_at_login, allow_own_computer_actions FROM user_settings WHERE user_id = {user_id}"
    )
    .select_one_as::<UserSettingsRow>()
    .await?;
    Ok(match row {
        Some(r) => UserSettings {
            // An unreadable stored mode falls back to the least privileged mode, never wider.
            default_answering_mode: parse_mode(&r.default_answering_mode)
                .unwrap_or(AnsweringMode::AskMeFirst),
            notifications_enabled: r.notifications_enabled,
            tray_count_enabled: r.tray_count_enabled,
            start_at_login: r.start_at_login,
            allow_own_computer_actions: r.allow_own_computer_actions,
        },
        None => UserSettings::default(),
    })
}

/// The account-wide "Actions from my other computers" flag for a batch of participants in one
/// query; participants without a settings row get the OFF default.
pub async fn allow_own_computer_actions_for(
    user_ids: &[i64],
) -> laravel::Result<HashMap<i64, bool>> {
    let mut out: HashMap<i64, bool> = user_ids
        .iter()
        .map(|id| (*id, DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS))
        .collect();
    if user_ids.is_empty() {
        return Ok(out);
    }
    let rows = db::query!(
        "SELECT user_id, allow_own_computer_actions FROM user_settings \
         WHERE user_id IN ({...user_ids})"
    )
    .select_as::<UserActionDefaultRow>()
    .await?;
    for row in rows {
        out.insert(row.user_id, row.allow_own_computer_actions);
    }
    Ok(out)
}

/// Saves a participant's web-portal preferences atomically.
///
/// `allow_own_computer_actions` is deliberately not written here: it only changes through
/// [`set_allow_own_computer_actions`] (tighten immediately, widen on a local ack, Law L8).
pub async fn save_settings(user_id: i64, settings: UserSettings) -> laravel::Result<()> {
    let mode = mode_str(settings.default_answering_mode);
    let notifications = settings.notifications_enabled;
    let tray_count = settings.tray_count_enabled;
    let start_at_login = settings.start_at_login;
    let allow_actions = DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS;
    let now = now_ms();
    db::query!(
        "INSERT INTO user_settings (user_id, default_answering_mode, notifications_enabled, \
         tray_count_enabled, start_at_login, allow_own_computer_actions, updated_at) \
         VALUES ({user_id}, {mode}, {notifications}, {tray_count}, {start_at_login}, \
         {allow_actions}, {now}) \
         ON CONFLICT(user_id) DO UPDATE SET \
           default_answering_mode = excluded.default_answering_mode, \
           notifications_enabled = excluded.notifications_enabled, \
           tray_count_enabled = excluded.tray_count_enabled, \
           start_at_login = excluded.start_at_login, \
           updated_at = excluded.updated_at"
    )
    .update()
    .await?;
    Ok(())
}

/// Writes the account-wide "Actions from my other computers" flag, creating the settings row with
/// defaults when the participant never saved settings before.
pub async fn set_allow_own_computer_actions(user_id: i64, allow: bool) -> laravel::Result<()> {
    let defaults = UserSettings::default();
    let mode = mode_str(defaults.default_answering_mode);
    let notifications = defaults.notifications_enabled;
    let tray_count = defaults.tray_count_enabled;
    let start_at_login = defaults.start_at_login;
    let now = now_ms();
    db::query!(
        "INSERT INTO user_settings (user_id, default_answering_mode, notifications_enabled, \
         tray_count_enabled, start_at_login, allow_own_computer_actions, updated_at) \
         VALUES ({user_id}, {mode}, {notifications}, {tray_count}, {start_at_login}, {allow}, \
         {now}) \
         ON CONFLICT(user_id) DO UPDATE SET \
           allow_own_computer_actions = excluded.allow_own_computer_actions, \
           updated_at = excluded.updated_at"
    )
    .update()
    .await?;
    Ok(())
}

/// Finds a participant by normalized email or handle (trim + lowercase).
///
/// Because valid emails always contain `@` and valid handles never do, the two identifier spaces
/// are disjoint and dispatched to their exact indexed column.
pub async fn find_for_login(login: &str) -> laravel::Result<Option<UserRow>> {
    let login = login.trim().to_lowercase();
    if login.contains('@') {
        find_by_email(&login).await
    } else {
        find_by_handle(&login).await
    }
}

/// Finds a participant by exact normalized handle (trim + lowercase).
pub async fn find_by_handle(handle: &str) -> laravel::Result<Option<UserRow>> {
    let handle = handle.trim().to_lowercase();
    db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE handle = {handle}"
    )
    .select_one_as()
    .await
}

/// Finds a participant by exact normalized email (trim + lowercase).
pub async fn find_by_email(email: &str) -> laravel::Result<Option<UserRow>> {
    let email = email.trim().to_lowercase();
    db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE email = {email}"
    )
    .select_one_as()
    .await
}

/// Finds a participant by public `pt_` identifier.
pub async fn find_by_public_id(public_id: &str) -> laravel::Result<Option<UserRow>> {
    db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Finds a batch of participants by public `pt_` identifiers in one query.
pub async fn find_many_by_public_ids(
    public_ids: &[String],
) -> laravel::Result<HashMap<String, UserRow>> {
    if public_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE public_id IN ({...public_ids})"
    )
    .select_as::<UserRow>()
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.public_id.clone(), row))
        .collect())
}

/// Scoped search over `allowed_ids` only: matches handle, display name, and active device names
/// using consistent Unicode case folding across SQLite and PostgreSQL. Never returns users outside
/// `allowed_ids`.
pub async fn search_within(
    allowed_ids: &[i64],
    query: &str,
    limit: i64,
) -> laravel::Result<Vec<UserRow>> {
    if allowed_ids.is_empty() || limit <= 0 {
        return Ok(Vec::new());
    }
    let max_results = usize::try_from(limit).unwrap_or(usize::MAX);
    let needle = query.trim().to_lowercase();

    let mut users: Vec<UserRow> = Vec::with_capacity(allowed_ids.len());
    for chunk in allowed_ids.chunks(500) {
        let rows = db::query!(
            "SELECT id, public_id, handle, name, email, password, created_at FROM users \
             WHERE id IN ({...chunk})"
        )
        .select_as::<UserRow>()
        .await?;
        users.extend(rows);
    }
    users.sort_by(|a, b| a.handle.cmp(&b.handle));

    if needle.is_empty() {
        users.truncate(max_results);
        return Ok(users);
    }

    let mut device_names_by_user: HashMap<i64, Vec<String>> = HashMap::new();
    for chunk in allowed_ids.chunks(500) {
        for device in super::devices::for_users_active(chunk).await? {
            device_names_by_user
                .entry(device.user_id)
                .or_default()
                .push(device.name.to_lowercase());
        }
    }

    let matched = users
        .into_iter()
        .filter(|user| {
            user.handle.to_lowercase().contains(&needle)
                || user.name.to_lowercase().contains(&needle)
                || device_names_by_user
                    .get(&user.id)
                    .is_some_and(|names| names.iter().any(|name| name.contains(&needle)))
        })
        .take(max_results)
        .collect();
    Ok(matched)
}

/// Creates a participant with a bcrypt-hashed password.
pub async fn create(
    handle: &str,
    name: &str,
    email: &str,
    password: &str,
) -> laravel::Result<UserRow> {
    let handle = handle.trim().to_lowercase();
    let email = email.trim().to_lowercase();
    if !crate::domain::is_valid_handle(&handle) {
        return Err(laravel::abort_with(
            422,
            "handles use a-z, 0-9, '.', '-' and '_' (excluding '.' and '..')",
        ));
    }
    if !crate::domain::is_valid_email(&email) {
        return Err(laravel::abort_with(422, "enter a valid email address"));
    }
    let name = crate::domain::clean_label(name)
        .ok_or_else(|| laravel::abort_with(422, "the display name is empty or too long"))?;
    if let Err(msg) = crate::domain::validate_password(password) {
        return Err(laravel::abort_with(422, msg));
    }
    let public_id = new_participant_id()?.to_string();
    let password = hash::make(password).await?;
    let now = now_ms();
    let id = db::query!(
        "INSERT INTO users (public_id, handle, name, email, password, created_at) \
         VALUES ({public_id}, {handle}, {name}, {email}, {password}, {now}) RETURNING id"
    )
    .insert_returning_id()
    .await?
    .ok_or_else(|| laravel::abort_with(500, "user insert returned no id"))?;
    find(id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "inserted user vanished"))
}

/// Replaces a participant's password with a freshly hashed value.
pub async fn set_password(user_id: i64, password: &str) -> laravel::Result<()> {
    let hashed = hash::make(password).await?;
    set_password_hash(user_id, &hashed).await
}

/// Replaces a participant's stored password hash directly (used by admin console resets that pass
/// a precomputed bcrypt hash so plaintext secrets never enter remote command logs).
pub async fn set_password_hash(user_id: i64, hashed: &PasswordHash) -> laravel::Result<()> {
    db::query!("UPDATE users SET password = {hashed} WHERE id = {user_id}")
        .update()
        .await?;
    Ok(())
}
