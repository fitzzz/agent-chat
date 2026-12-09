//! `platform_api::conformance` for the portable [`HeadlessPlatform`] on every OS flavor.

use agentchat_platform_api::Os;
use agentchat_platform_api::conformance::{
    Expectations, daemon_platform_conforms, shell_platform_conforms,
};
use agentchat_platform_portable::HeadlessPlatform;

#[tokio::test]
async fn headless_platform_conforms_for_every_os_flavor() {
    for os in [Os::Linux, Os::Macos, Os::Windows] {
        let root = tempfile::tempdir().unwrap();
        let platform = HeadlessPlatform::rooted(os, root.path());
        let endpoint = root.path().join("c.sock").to_string_lossy().into_owned();
        let exp = Expectations::headless(endpoint);
        daemon_platform_conforms(&platform.daemon(), &exp)
            .await
            .unwrap_or_else(|e| panic!("{os:?} daemon: {e}"));
        shell_platform_conforms(&platform.shell(), &exp)
            .await
            .unwrap_or_else(|e| panic!("{os:?} shell: {e}"));
    }
}
