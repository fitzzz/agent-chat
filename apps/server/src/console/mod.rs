//! Console commands and the schedule.

use laravel::console::{Console, command};
use laravel::schedule::{self, Schedule};

use crate::domain::now_ms;
use crate::store::{logins, mailbox};

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("mailbox:prune").hourly();
}

/// Deletes mailbox rows past their TTL (<= 72 h) and stale device-login attempts.
pub async fn prune() -> laravel::Result<(u64, u64)> {
    let now = now_ms();
    let envelopes = mailbox::prune_expired(now).await?;
    let logins = logins::prune(now).await?;
    Ok((envelopes, logins))
}

/// Prune expired mailbox envelopes and stale device logins (runs hourly).
#[command("mailbox:prune")]
pub async fn prune_command(console: &mut Console) -> laravel::Result<()> {
    let (envelopes, logins) = prune().await?;
    console.success(format!(
        "Pruned {envelopes} expired envelope(s) and {logins} stale device login(s)."
    ));
    Ok(())
}

/// Create a participant who can sign in to the dashboard and approve devices.
#[command("user:create")]
pub async fn create_user(
    /// Lowercase handle (a-z, 0-9, '.', '-', '_').
    handle: String,
    /// Display name.
    name: String,
    /// Email address used to sign in.
    email: String,
    /// Initial password (prompted for when omitted).
    #[arg(long)]
    password: Option<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    let password = match password {
        Some(password) => password,
        None => console
            .password("Password")
            .required(true)
            .await
            .map_err(|error| laravel::abort_with(422, error.to_string()))?,
    };
    if password.chars().count() < 12 {
        return Err(laravel::abort_with(
            422,
            "passwords need at least 12 characters",
        ));
    }
    let user = crate::store::users::create(&handle, &name, &email, &password).await?;
    console.success(format!("Created {} ({}).", user.handle, user.public_id));
    Ok(())
}
