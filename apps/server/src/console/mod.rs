//! Console commands and the schedule.

use laravel::console::{Console, command};
use laravel::schedule::{self, Schedule};

use crate::domain::{now_ms, validate_password};
use crate::store::{logins, mailbox, shares};

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("mailbox:prune").hourly();
}

/// Deletes mailbox rows past their TTL (<= 72 h), stale device-login attempts, and retires
/// orphaned grantee-only sessions whose paired grants have all expired.
pub async fn prune() -> laravel::Result<(u64, u64)> {
    let now = now_ms();
    let envelopes = mailbox::prune_expired(now).await?;
    let logins = logins::prune(now).await?;
    let _ = shares::prune_orphaned_grantee_sessions(now).await?;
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
    if let Err(msg) = validate_password(&password) {
        return Err(laravel::abort_with(422, msg));
    }
    let user = crate::store::users::create(&handle, &name, &email, &password).await?;
    console.success(format!("Created {} ({}).", user.handle, user.public_id));
    Ok(())
}
