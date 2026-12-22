//! Capability flags per operating system (drives connector branching without target-OS
//! conditionals anywhere in shared code).

use agentchat_platform_api::{Os, PlatformCapabilities, RuntimeProfile};

/// `sun_path` capacity on Linux (`struct sockaddr_un`).
pub const LINUX_MAX_SOCKET_PATH: usize = 108;
/// `sun_path` capacity on macOS / BSD.
pub const MACOS_MAX_SOCKET_PATH: usize = 104;
/// Named pipe name limit on Windows.
pub const WINDOWS_MAX_PIPE_NAME: usize = 256;

/// Baseline capabilities for `os` with no native desktop integration.
#[must_use]
pub fn headless_capabilities(os: Os) -> PlatformCapabilities {
    let (hold, codex_socket, max_path) = match os {
        Os::Linux => (false, true, LINUX_MAX_SOCKET_PATH),
        Os::Macos => (false, true, MACOS_MAX_SOCKET_PATH),
        // Native Windows: Claude Code's messaging pipe needs a daemon-held token, and Codex has
        // no control socket.
        Os::Windows => (true, false, WINDOWS_MAX_PIPE_NAME),
    };
    PlatformCapabilities {
        os,
        desktop: None,
        headless: true,
        has_native_tray: false,
        has_notification_actions: false,
        requires_daemon_claude_hold: hold,
        supports_codex_control_socket: codex_socket,
        max_local_socket_path_bytes: max_path,
        runtime_profile: RuntimeProfile::Standard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_os_flags() {
        for os in [Os::Linux, Os::Macos, Os::Windows] {
            assert_eq!(
                headless_capabilities(os).runtime_profile,
                RuntimeProfile::Standard
            );
        }
        let win = headless_capabilities(Os::Windows);
        assert!(win.requires_daemon_claude_hold);
        assert!(!win.supports_codex_control_socket);
        assert_eq!(win.max_local_socket_path_bytes, 256);
        let mac = headless_capabilities(Os::Macos);
        assert!(!mac.requires_daemon_claude_hold);
        assert!(mac.supports_codex_control_socket);
        assert_eq!(mac.max_local_socket_path_bytes, 104);
        assert_eq!(
            headless_capabilities(Os::Linux).max_local_socket_path_bytes,
            108
        );
    }
}
