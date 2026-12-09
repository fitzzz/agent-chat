use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, ShellPlatform};

pub fn select_shell_platform(brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        agentchat_platform_linux::shell_platform(brand)
    }
    #[cfg(target_os = "macos")]
    {
        agentchat_platform_macos::shell_platform(brand)
    }
    #[cfg(target_os = "windows")]
    {
        agentchat_platform_windows::shell_platform(brand)
    }
}
