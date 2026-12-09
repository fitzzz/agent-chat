#![forbid(unsafe_code)]

//! WP-5 OS-agnostic desktop shell view loop projecting `TrayView` to `TrayModel` + `Notifier`
//! over local IPC, plus optional `127.0.0.1:0` bearer-token loopback View HTTP/SSE bridge.

use agentchat_platform_api::ShellPlatform;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Default)]
pub struct ShellConfig {
    pub enable_loopback_bridge: bool,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ShellError {
    #[error("IPC connection error: {0}")]
    Ipc(String),
    #[error("platform error: {0}")]
    Platform(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

pub async fn run_shell(
    _platform: ShellPlatform,
    _cfg: ShellConfig,
    _shutdown: CancellationToken,
) -> Result<(), ShellError> {
    Err(ShellError::NotImplemented("WP-5"))
}
