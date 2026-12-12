#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert loudly"
)]

//! Single-version lockstep check for `agentchat-tray --version` (Invariant U1).

use std::process::Command;

#[test]
fn tray_version_matches_release_version() {
    let expected = include_str!("../../installer/version.txt").trim();
    assert_eq!(agentchat_brand::RELEASE_VERSION, expected);
    for flag in ["--version", "-V"] {
        let out = Command::new(env!("CARGO_BIN_EXE_agentchat-tray"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "flag {flag} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.trim(), format!("agentchat-tray {expected}"));
    }
}
