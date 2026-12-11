#![forbid(unsafe_code)]

//! `agentchat-tray`: the desktop shell process. It is a pure IPC view client of `agentchatd`
//! (Law L5): `crates/shell` renders snapshots through the OS tray, the native desktop panel
//! (`PanelHost`: GTK4 layer-shell on Linux, `NoPanel` elsewhere), and the notifier selected in
//! `platform_select.rs`, the only OS-aware file in this crate. No GTK call lives here.

mod platform_select;

use std::process::ExitCode;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::conformance::{Expectations, shell_platform_conforms};
use agentchat_platform_api::{SandboxStrength, ShellPlatform};
use agentchat_shell::bridge::BridgeInfo;
use agentchat_shell::{ShellConfig, run_shell};
use tokio_util::sync::CancellationToken;

/// File in the runtime directory where Round-2 views find the loopback bridge.
pub const BRIDGE_FILE: &str = "ui-bridge.json";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Args {
    ui_bridge: bool,
    endpoint: Option<String>,
    conformance: bool,
    version: bool,
    help: bool,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ui-bridge" => out.ui_bridge = true,
            "--conformance" => out.conformance = true,
            "--endpoint" => out.endpoint = Some(it.next().ok_or("--endpoint needs a value")?),
            "-V" | "--version" => out.version = true,
            "-h" | "--help" => out.help = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(out)
}

const USAGE: &str = "agentchat-tray [--ui-bridge] [--endpoint <daemon endpoint>] [--conformance] [--version]\n\
  --ui-bridge    serve snapshots to local web views on 127.0.0.1 (details in <runtime>/ui-bridge.json)\n\
  --conformance  check the desktop tray and notifications on this session, then exit\n\
  -V, --version  print version and exit\n\
  Left-click the tray icon for the panel; right-click for the fallback menu.";

fn bridge_config(platform: &ShellPlatform) -> Result<ShellConfig, String> {
    let mut token = [0u8; 32];
    platform_select::fill_random(&mut token).map_err(|e| e.to_string())?;
    let file = platform.paths.runtime_dir().join(BRIDGE_FILE);
    let sink = Arc::new(move |info: &BridgeInfo| {
        let json = bridge_file_contents(info);
        platform_select::write_private_file(&file, json.as_bytes()).map_err(|e| e.to_string())
    });
    Ok(ShellConfig {
        enable_loopback_bridge: true,
        bridge_token: Some(token),
        bridge_sink: Some(sink),
        ..ShellConfig::default()
    })
}

fn panel_status(available: bool) -> &'static str {
    if available {
        "native panel available"
    } else {
        "no native panel; notifications and web portal"
    }
}

/// `ui-bridge.json` contents (hand-rolled: the tray has no JSON dependency of its own).
fn bridge_file_contents(info: &BridgeInfo) -> String {
    format!(
        "{{\"v\":{},\"url\":\"{}\",\"token\":\"{}\"}}\n",
        info.v, info.url, info.token
    )
}

async fn conformance(platform: &ShellPlatform) -> Result<(), String> {
    let exp = Expectations {
        require_native_tray: true,
        require_notifications: true,
        require_sandbox: SandboxStrength::None,
        ipc_endpoint: String::new(),
    };
    shell_platform_conforms(platform, &exp).await
}

async fn run(args: Args) -> Result<(), String> {
    let brand = Brand::CURRENT;
    let platform = platform_select::select_shell_platform(&brand).map_err(|e| e.to_string())?;
    if args.conformance {
        conformance(&platform).await?;
        println!(
            "desktop conformance OK ({:?}, {})",
            platform.caps.desktop,
            panel_status(platform.panel.available())
        );
        return Ok(());
    }
    let bridge_file = args
        .ui_bridge
        .then(|| platform.paths.runtime_dir().join(BRIDGE_FILE));
    let mut cfg = if args.ui_bridge {
        bridge_config(&platform)?
    } else {
        ShellConfig::default()
    };
    cfg.endpoint = args
        .endpoint
        .or_else(|| std::env::var(brand.env_var("ENDPOINT")).ok());
    cfg.cookie = std::env::var(brand.env_var("IPC_COOKIE")).ok();
    let shutdown = CancellationToken::new();
    let on_signal = shutdown.clone();
    tokio::spawn(async move {
        platform_select::terminate_requested().await;
        on_signal.cancel();
    });
    let result = run_shell(platform, cfg, shutdown)
        .await
        .map_err(|e| e.to_string());
    if let Some(path) = bridge_file {
        let _ = std::fs::remove_file(path);
    }
    result
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env(Brand::CURRENT.env_var("LOG"))
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) if a.help => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(a) if a.version => {
            println!(
                "{} {}",
                Brand::CURRENT.bin_tray,
                agentchat_brand::RELEASE_VERSION
            );
            return ExitCode::SUCCESS;
        }
        Ok(a) => a,
        Err(e) => {
            eprintln!("agentchat-tray: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("agentchat-tray: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agentchat-tray: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let a = parse_args(["--ui-bridge", "--endpoint", "/x.sock"].map(String::from)).unwrap();
        assert!(a.ui_bridge);
        assert_eq!(a.endpoint.as_deref(), Some("/x.sock"));
        assert!(parse_args(["--endpoint".to_string()]).is_err());
        assert!(parse_args(["--bogus".to_string()]).is_err());
        assert!(parse_args(["--help".to_string()]).unwrap().help);
        assert!(parse_args(["--version".to_string()]).unwrap().version);
        assert!(parse_args(["-V".to_string()]).unwrap().version);
    }

    #[test]
    fn usage_and_panel_status_are_plain() {
        assert!(USAGE.contains("Left-click the tray icon for the panel"));
        assert_eq!(panel_status(true), "native panel available");
        assert!(panel_status(false).contains("web portal"));
        assert!(!USAGE.contains('\u{2014}'));
    }

    #[test]
    fn bridge_file_is_valid_json_shape() {
        let text = bridge_file_contents(&BridgeInfo {
            v: 1,
            url: "http://127.0.0.1:4321".into(),
            token: "ab".repeat(32),
        });
        assert!(text.starts_with("{\"v\":1,\"url\":\"http://127.0.0.1:4321\",\"token\":\""));
        assert!(text.ends_with("\"}\n"));
    }

    #[test]
    fn platform_is_selected_for_this_os() {
        let platform = platform_select::select_shell_platform(&Brand::CURRENT).unwrap();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        platform_select::fill_random(&mut a).unwrap();
        platform_select::fill_random(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(!platform.paths.daemon_socket_name().is_empty());
    }
}
