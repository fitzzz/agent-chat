//! `platform_api::conformance` for the macOS peer crate (headless expectations).

use agentchat_platform_api::conformance::{
    Expectations, daemon_platform_conforms, shell_platform_conforms,
};
use agentchat_platform_portable::{HeadlessPlatform, PortablePaths};

#[tokio::test]
async fn mac_platform_conforms_headless() {
    let root = tempfile::tempdir().unwrap();
    let tag = agentchat_platform_macos::user_tag(Some("conformance"), "/");
    let paths = PortablePaths::rooted(root.path())
        .with_socket_name(agentchat_platform_macos::socket_path(&tag));
    let platform = HeadlessPlatform::from_parts(agentchat_platform_macos::capabilities(), paths);
    let exp = Expectations::headless(root.path().join("m.sock").to_string_lossy().into_owned());
    daemon_platform_conforms(&platform.daemon(), &exp)
        .await
        .unwrap();
    shell_platform_conforms(&platform.shell(), &exp)
        .await
        .unwrap();
}
