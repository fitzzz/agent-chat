//! Small helpers shared by the API and dashboard handlers.

use agentchat_brand::Brand;
use agentchat_server_contract::DirectoryParticipant;
use agentchat_server_contract::web::InstallCommand;

use crate::domain::now_ms;
use crate::relay::hub::{Hub, HubEvent, Signal};
use crate::store::devices;
use crate::store::users::UserRow;

/// This instance's public origin (`APP_URL` without a trailing slash).
#[must_use]
pub fn server_url() -> String {
    let raw = &laravel::config().app.url;
    crate::domain::validate_server_origin(raw)
        .unwrap_or_else(|_| raw.trim_end_matches('/').to_owned())
}

fn sh_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn ps_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

/// OS-specific install commands with the server URL pre-filled and shell-quoted.
#[must_use]
pub fn install_commands(origin: &str) -> Vec<InstallCommand> {
    let brand = Brand::CURRENT;
    let env = brand.env_var("SERVER");
    let unix_url = sh_quote(&format!("{origin}/install/unix"));
    let unix_origin = sh_quote(origin);
    let ps_origin = ps_quote(origin);
    let ps_url = ps_quote(&format!("{origin}/install.ps1"));
    vec![
        InstallCommand {
            os: "linux".into(),
            label: "Linux".into(),
            command: format!("curl -fsSL {unix_url} | sh -s -- --server {unix_origin}"),
        },
        InstallCommand {
            os: "macos".into(),
            label: "macOS".into(),
            command: format!("curl -fsSL {unix_url} | sh -s -- --server {unix_origin}"),
        },
        InstallCommand {
            os: "windows".into(),
            label: "Windows (PowerShell)".into(),
            command: format!("$env:{env}={ps_origin}; irm {ps_url} | iex"),
        },
    ]
}

/// A participant's directory entry: public identity, active devices, online flag. Never email.
pub async fn directory_entry(user: &UserRow) -> laravel::Result<DirectoryParticipant> {
    let mut entries = directory_entries(std::slice::from_ref(user)).await?;
    entries
        .pop()
        .ok_or_else(|| laravel::abort_with(500, "directory entry vanished"))
}

/// Batched directory entries for a slice of participants in constant queries per chunk (zero N+1),
/// preserving input order and omitting revoked devices and LAN presence fields.
pub async fn directory_entries(users: &[UserRow]) -> laravel::Result<Vec<DirectoryParticipant>> {
    if users.is_empty() {
        return Ok(Vec::new());
    }
    let now = now_ms();
    let mut devices_by_user: std::collections::HashMap<i64, Vec<devices::DeviceRow>> =
        std::collections::HashMap::with_capacity(users.len());
    let mut user_ids: Vec<i64> = users.iter().map(|u| u.id).collect();
    user_ids.sort_unstable();
    user_ids.dedup();
    for chunk in user_ids.chunks(500) {
        for device in devices::for_users_active(chunk).await? {
            devices_by_user
                .entry(device.user_id)
                .or_default()
                .push(device);
        }
    }
    let mut out = Vec::with_capacity(users.len());
    for user in users {
        let rows = devices_by_user.get(&user.id).map_or(&[][..], Vec::as_slice);
        let online = rows.iter().any(|device| device.is_online(now));
        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            records.push(row.record()?);
        }
        out.push(DirectoryParticipant {
            id: user.participant()?,
            handle: user.handle.clone(),
            display_name: user.name.clone(),
            online,
            devices: records,
        });
    }
    Ok(out)
}

/// Tells every active device of a participant that `what` changed.
pub async fn notify_user(hub: &Hub, user_id: i64, what: &str) -> laravel::Result<()> {
    for device in devices::for_user(user_id, false).await? {
        notify_device(hub, device.id, what).await;
    }
    Ok(())
}

/// Tells every active device of a batch of participants that `what` changed in one device query
/// per chunk (zero N+1 queries), optionally skipping one originating device.
pub async fn notify_users_except_device(
    hub: &Hub,
    user_ids: &[i64],
    exclude_device: Option<i64>,
    what: &str,
) -> laravel::Result<()> {
    if user_ids.is_empty() {
        return Ok(());
    }
    let mut unique: Vec<i64> = user_ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    for chunk in unique.chunks(500) {
        for device in devices::for_users_active(chunk).await? {
            if Some(device.id) == exclude_device {
                continue;
            }
            notify_device(hub, device.id, what).await;
        }
    }
    Ok(())
}

/// Tells every active device of a batch of participants that `what` changed in one device query
/// per chunk (zero N+1 queries).
pub async fn notify_users_bulk(hub: &Hub, user_ids: &[i64], what: &str) -> laravel::Result<()> {
    notify_users_except_device(hub, user_ids, None, what).await
}

/// Tells direct-grant peers and the user's other active devices that `device_id`'s LAN presence
/// changed (excluding group co-member-only relations and `device_id` itself).
pub async fn notify_presence_peers(hub: &Hub, user_id: i64, device_id: i64) -> laravel::Result<()> {
    let mut user_ids = crate::store::shares::direct_grant_related_user_ids(user_id).await?;
    user_ids.push(user_id);
    notify_users_except_device(hub, &user_ids, Some(device_id), "presence").await
}

/// Tells one device that `what` changed.
pub async fn notify_device(hub: &Hub, device: i64, what: &str) {
    hub.notify(HubEvent {
        device,
        signal: Signal::Changed { what: what.into() },
    })
    .await;
}

/// Accepts `linux`, `macos`, `windows`, or another short lowercase OS token.
#[must_use]
pub fn clean_os(raw: &str) -> Option<String> {
    let os = raw.trim().to_ascii_lowercase();
    (!os.is_empty()
        && os.len() <= 32
        && os
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then_some(os)
}
