//! `platform_api::conformance` for the Windows peer crate (headless expectations).
//!
//! The IPC probe uses a filesystem endpoint so the suite runs on every CI host; on Windows the
//! same portable code path serves `\\.\pipe\` names.

use agentchat_platform_api::conformance::{
    Expectations, daemon_platform_conforms, shell_platform_conforms,
};
use agentchat_platform_portable::{HeadlessPlatform, PortablePaths};

#[tokio::test]
async fn windows_platform_conforms_headless() {
    let root = tempfile::tempdir().unwrap();
    let paths = PortablePaths::rooted(root.path()).with_socket_name(
        agentchat_platform_windows::pipe_name(&agentchat_brand::Brand::CURRENT, Some("ci")),
    );
    let platform = HeadlessPlatform::from_parts(agentchat_platform_windows::capabilities(), paths);
    assert!(platform.caps().requires_daemon_claude_hold);
    assert!(!platform.caps().supports_codex_control_socket);
    let exp = Expectations::headless(root.path().join("w.sock").to_string_lossy().into_owned());
    daemon_platform_conforms(&platform.daemon(), &exp)
        .await
        .unwrap();
    shell_platform_conforms(&platform.shell(), &exp)
        .await
        .unwrap();
}
