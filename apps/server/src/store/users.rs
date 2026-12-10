//! Participants (`users`).

use std::collections::HashMap;

use agentchat_protocol::{AnsweringMode, ParticipantId};
use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::hash::{self, PasswordHash};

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
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            default_answering_mode: AnsweringMode::AskMeFirst,
            notifications_enabled: true,
            tray_count_enabled: true,
            start_at_login: true,
        }
    }
}

#[derive(Debug, db::FromRow)]
struct UserSettingsRow {
    default_answering_mode: String,
    notifications_enabled: bool,
    tray_count_enabled: bool,
    start_at_login: bool,
}

fn mode_to_sql(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::AskMeFirst => "ask_me_first",
        AnsweringMode::SharedContextOnly => "shared_context_only",
        AnsweringMode::ReadOnlySideHelper => "read_only_side_helper",
    }
}

fn mode_from_sql(raw: &str) -> AnsweringMode {
    match raw {
        "shared_context_only" => AnsweringMode::SharedContextOnly,
        "read_only_side_helper" => AnsweringMode::ReadOnlySideHelper,
        _ => AnsweringMode::AskMeFirst,
    }
}

/// Loads a participant's persisted settings, returning defaults if none have been saved yet.
pub async fn get_settings(user_id: i64) -> laravel::Result<UserSettings> {
    let row = db::query!(
        "SELECT default_answering_mode, notifications_enabled, tray_count_enabled, start_at_login \
         FROM user_settings WHERE user_id = {user_id}"
    )
    .select_one_as::<UserSettingsRow>()
    .await?;
    Ok(match row {
        Some(r) => UserSettings {
            default_answering_mode: mode_from_sql(&r.default_answering_mode),
            notifications_enabled: r.notifications_enabled,
            tray_count_enabled: r.tray_count_enabled,
            start_at_login: r.start_at_login,
        },
        None => UserSettings::default(),
    })
}

/// Saves a participant's web-portal settings atomically.
pub async fn save_settings(user_id: i64, settings: UserSettings) -> laravel::Result<()> {
    let mode = mode_to_sql(settings.default_answering_mode);
    let notifications = settings.notifications_enabled;
    let tray_count = settings.tray_count_enabled;
    let start_at_login = settings.start_at_login;
    let now = now_ms();
    db::query!(
        "INSERT INTO user_settings (user_id, default_answering_mode, notifications_enabled, \
         tray_count_enabled, start_at_login, updated_at) \
         VALUES ({user_id}, {mode}, {notifications}, {tray_count}, {start_at_login}, {now}) \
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

/// Finds a participant by normalized email or handle (trim + lowercase).
pub async fn find_for_login(login: &str) -> laravel::Result<Option<UserRow>> {
    let login = login.trim().to_lowercase();
    db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE email = {login} OR handle = {login}"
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

/// Directory search over handle, display name, and active device names
/// (case-insensitive prefix/substring match).
pub async fn search(query: &str, limit: i64) -> laravel::Result<Vec<UserRow>> {
    let needle = format!(
        "%{}%",
        query
            .trim()
            .to_lowercase()
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_")
    );
    db::query!(
        "SELECT id, public_id, handle, name, email, password, created_at FROM users \
         WHERE LOWER(handle) LIKE {needle} ESCAPE '!' \
            OR LOWER(name) LIKE {needle} ESCAPE '!' \
            OR EXISTS ( \
                SELECT 1 FROM devices d \
                WHERE d.user_id = users.id \
                  AND d.revoked_at IS NULL \
                  AND LOWER(d.name) LIKE {needle} ESCAPE '!' \
            ) \
         ORDER BY handle LIMIT {limit}"
    )
    .select_as()
    .await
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
    if handle.is_empty()
        || handle.len() > 64
        || !handle.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.'
        })
    {
        return Err(laravel::abort_with(
            422,
            "handles use a-z, 0-9, '.', '-' and '_'",
        ));
    }
    let name = crate::domain::clean_label(name)
        .ok_or_else(|| laravel::abort_with(422, "the display name is empty or too long"))?;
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
