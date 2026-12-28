//! `platform_api::conformance` for the macOS peer crate (headless expectations).

use std::sync::Arc;

use agentchat_platform_api::AppPaths as _;
use agentchat_platform_api::conformance::{
    Expectations, daemon_platform_conforms, shell_platform_conforms,
};
use agentchat_platform_portable::{HeadlessPlatform, PortablePaths};

#[tokio::test]
async fn mac_platform_conforms_headless() {
    let root = tempfile::tempdir().unwrap();
    let paths = PortablePaths::rooted(root.path());
    let socket = agentchat_platform_macos::socket_path_for_instance(
        None,
        &paths.state_dir(),
        None,
        paths.instance_suffix(),
    )
    .unwrap();
    let paths = paths.with_socket_name(socket);
    let platform = HeadlessPlatform::from_parts(agentchat_platform_macos::capabilities(), paths)
        .with_secret_writer(Arc::new(agentchat_platform_macos::write_private_file))
        .with_ipc_hooks(
            Arc::new(agentchat_platform_macos::ensure_private_dir),
            Arc::new(agentchat_platform_macos::harden_socket_file),
        );
    let mut daemon = platform.daemon();
    daemon.processes = Arc::new(agentchat_platform_macos::inspector::MacosProcessInspector::new());
    #[cfg(unix)]
    {
        daemon.ipc = Arc::new(agentchat_platform_macos::uds::MacosUdsIpc::new().unwrap());
    }
    let exp = Expectations::headless(root.path().join("m.sock").to_string_lossy().into_owned());
    daemon_platform_conforms(&daemon, &exp).await.unwrap();
    shell_platform_conforms(&platform.shell(), &exp)
        .await
        .unwrap();
}

#[tokio::test]
async fn mac_shell_has_no_native_panel_yet() {
    let shell = agentchat_platform_macos::shell_platform(&agentchat_brand::Brand::CURRENT).unwrap();
    assert!(!shell.panel.available());
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    assert!(shell.panel.start(tx).await.is_ok());
    assert!(shell.panel.stop().await.is_ok());
}
