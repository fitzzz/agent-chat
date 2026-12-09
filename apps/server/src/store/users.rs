//! Participants (`users`).

use agentchat_protocol::ParticipantId;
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
