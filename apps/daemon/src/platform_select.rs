use agentchat_brand::Brand;
use agentchat_platform_api::{DaemonPlatform, PlatformError};

pub fn select_daemon_platform(brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        agentchat_platform_linux::daemon_platform(brand)
    }
    #[cfg(target_os = "macos")]
    {
        agentchat_platform_macos::daemon_platform(brand)
    }
    #[cfg(target_os = "windows")]
    {
        agentchat_platform_windows::daemon_platform(brand)
    }
}
