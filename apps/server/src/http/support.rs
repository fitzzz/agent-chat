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
    laravel::config().app.url.trim_end_matches('/').to_owned()
}

/// OS-specific install commands with the server URL pre-filled.
#[must_use]
pub fn install_commands(origin: &str) -> Vec<InstallCommand> {
    let brand = Brand::CURRENT;
    let cli = brand.bin_cli;
    let env = brand.env_var("SERVER");
    vec![
        InstallCommand {
            os: "linux".into(),
            label: "Linux".into(),
            command: format!("curl -fsSL {origin}/install/unix | sh -s -- --server {origin}"),
        },
        InstallCommand {
            os: "macos".into(),
            label: "macOS".into(),
            command: format!("curl -fsSL {origin}/install/unix | sh -s -- --server {origin}"),
        },
        InstallCommand {
            os: "windows".into(),
            label: "Windows (PowerShell)".into(),
            command: format!(
                "$env:{env}='{origin}'; irm {origin}/install.ps1 | iex; {cli} setup --server {origin}"
            ),
        },
    ]
}

/// A participant's directory entry: public identity, active devices, online flag. Never email.
pub async fn directory_entry(user: &UserRow) -> laravel::Result<DirectoryParticipant> {
    let now = now_ms();
    let rows = devices::for_user(user.id, false).await?;
    let online = rows.iter().any(|device| device.is_online(now));
    let mut records = Vec::with_capacity(rows.len());
    for row in &rows {
        records.push(row.record()?);
    }
    Ok(DirectoryParticipant {
        id: user.participant()?,
        handle: user.handle.clone(),
        display_name: user.name.clone(),
        online,
        devices: records,
    })
}

/// Tells every active device of a participant that `what` changed.
pub async fn notify_user(hub: &Hub, user_id: i64, what: &str) -> laravel::Result<()> {
    for device in devices::for_user(user_id, false).await? {
        notify_device(hub, device.id, what).await;
    }
    Ok(())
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
