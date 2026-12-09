#![forbid(unsafe_code)]

//! WP-5 Omarchy Linux v1 platform implementation (`ksni 0.3.8` SNI tray, custom `zbus 5`
//! `org.freedesktop.Notifications` proxy, `keyring-core` + `zbus-secret-service-keyring-store`,
//! `SO_PEERCRED` UDS, `/proc` inspector, `bwrap` sandbox, `systemd --user`, `pkcheck`).

use agentchat_brand::Brand;
use agentchat_platform_api::{DaemonPlatform, PlatformError, ShellPlatform};

pub fn daemon_platform(_brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    Err(PlatformError::NotImplemented("WP-5"))
}

pub fn shell_platform(_brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    Err(PlatformError::NotImplemented("WP-5"))
}
