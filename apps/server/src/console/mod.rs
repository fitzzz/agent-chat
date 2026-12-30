//! Console commands and the schedule.

use std::io::Read as _;

use laravel::console::{Console, command};
use laravel::hash::{self, PasswordHash};
use laravel::schedule::{self, Schedule};

use crate::domain::{now_ms, validate_password};
use crate::store::{blobs, logins, mailbox, shares, users};

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("mailbox:prune").hourly();
}

/// Deletes mailbox rows past their TTL (<= 7 d), stale device-login attempts, expired/incomplete
/// encrypted blobs (<= 7 d / 24 h incomplete), and retires orphaned grantee-only sessions whose
/// paired grants have all expired.
pub async fn prune() -> laravel::Result<(u64, u64)> {
    let (envelopes, logins, _) = prune_all().await?;
    Ok((envelopes, logins))
}

/// Like [`prune`], also returning the number of expired/incomplete encrypted blobs pruned.
pub async fn prune_all() -> laravel::Result<(u64, u64, u64)> {
    let now = now_ms();
    let envelopes = mailbox::prune_expired(now).await?;
    let logins = logins::prune(now).await?;
    let pruned_blobs = blobs::prune_expired_and_incomplete(now).await?;
    let _ = shares::prune_orphaned_grantee_sessions(now).await?;
    Ok((envelopes, logins, pruned_blobs))
}

/// Prune expired mailbox envelopes, stale device logins, and expired/incomplete blobs (runs hourly).
#[command("mailbox:prune")]
pub async fn prune_command(console: &mut Console) -> laravel::Result<()> {
    let (envelopes, logins, pruned_blobs) = prune_all().await?;
    console.success(format!(
        "Pruned {envelopes} expired envelope(s), {logins} stale device login(s), and {pruned_blobs} blob(s)."
    ));
    Ok(())
}

/// Validates a precomputed bcrypt hash (`$2a$`, `$2b$`, or `$2y$`, cost >= 10, 60 ASCII chars)
/// before storing it for a participant.
pub fn parse_bcrypt_hash(raw: &str) -> Result<PasswordHash, &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() != 60 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("password hash must be a 60-character bcrypt string");
    }
    let Some(rest) = trimmed
        .strip_prefix("$2y$")
        .or_else(|| trimmed.strip_prefix("$2b$"))
        .or_else(|| trimmed.strip_prefix("$2a$"))
    else {
        return Err("password hash must start with $2y$, $2b$, or $2a$");
    };
    let Some((cost_str, body)) = rest.split_once('$') else {
        return Err("password hash is missing its bcrypt cost delimiter");
    };
    let cost: u32 = cost_str
        .parse()
        .map_err(|_| "password hash has an invalid bcrypt cost")?;
    if !(10..=31).contains(&cost) || body.len() != 53 {
        return Err("password hash must use bcrypt cost 10..=31 with a 53-character salt+digest");
    }
    Ok(PasswordHash::from(trimmed))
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
    let user = users::create(&handle, &name, &email, &password).await?;
    console.success(format!("Created {} ({}).", user.handle, user.public_id));
    Ok(())
}

/// Compute a `$2y$` bcrypt password hash locally from stdin (so plaintext passwords never enter
/// remote command history when paired with `user:reset-password --password-hash`).
#[command("user:hash-password")]
pub async fn hash_password_command(console: &mut Console) -> laravel::Result<()> {
    let mut raw = String::new();
    std::io::stdin()
        .take(256)
        .read_to_string(&mut raw)
        .map_err(|error| laravel::abort_with(422, format!("failed reading stdin: {error}")))?;
    let password = raw.trim_end_matches(['\r', '\n']);
    if let Err(msg) = validate_password(password) {
        return Err(laravel::abort_with(422, msg));
    }
    let hashed = hash::make(password).await?;
    console.line(hashed.as_str());
    Ok(())
}

/// Reset a participant's dashboard password by handle (with or without leading `@`) or email.
///
/// Accepts `--password-hash` (a precomputed `$2y$`/`$2b$`/`$2a$` bcrypt hash from
/// `user:hash-password`) so plaintext passwords never appear in remote command history.
#[command("user:reset-password")]
pub async fn reset_user_password(
    /// Participant handle (with or without leading `@`) or email address.
    login: String,
    /// New plaintext password (prompted for when neither `--password` nor `--password-hash` is given).
    #[arg(long)]
    password: Option<String>,
    /// Precomputed bcrypt hash (`$2y$`/`$2b$`/`$2a$`, cost >= 10); avoids plaintext in remote logs.
    #[arg(long)]
    password_hash: Option<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    if password.is_some() && password_hash.is_some() {
        return Err(laravel::abort_with(
            422,
            "pass either --password or --password-hash, not both",
        ));
    }
    let lookup = login.trim().trim_start_matches('@');
    if lookup.is_empty() {
        return Err(laravel::abort_with(422, "enter a handle or email"));
    }
    let Some(user) = users::find_for_login(lookup).await? else {
        return Err(laravel::abort_with(
            404,
            format!("no participant found matching `{lookup}`"),
        ));
    };
    if let Some(raw_hash) = password_hash {
        let hashed = parse_bcrypt_hash(&raw_hash).map_err(|msg| laravel::abort_with(422, msg))?;
        users::set_password_hash(user.id, &hashed).await?;
    } else {
        let password = match password {
            Some(password) => password,
            None => console
                .password("New password")
                .required(true)
                .await
                .map_err(|error| laravel::abort_with(422, error.to_string()))?,
        };
        if let Err(msg) = validate_password(&password) {
            return Err(laravel::abort_with(422, msg));
        }
        users::set_password(user.id, &password).await?;
    }
    console.success(format!(
        "Reset password for @{} ({}).",
        user.handle, user.public_id
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_bcrypt_hash;

    #[test]
    fn parse_bcrypt_hash_validates_format_and_cost() {
        let valid = "$2y$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234";
        assert_eq!(valid.len(), 60);
        assert_eq!(parse_bcrypt_hash(valid).unwrap().as_str(), valid);
        assert!(parse_bcrypt_hash("not-a-hash").is_err());
        assert!(
            parse_bcrypt_hash("$2y$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234")
                .is_err()
        );
        assert!(
            parse_bcrypt_hash("$argon2id$v=19$m=65536,t=3,p=4$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbb")
                .is_err()
        );
    }
}
