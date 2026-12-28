#![forbid(unsafe_code)]

//! `agentchatd`: the headless per-user daemon. This crate only composes: the OS is chosen in
//! `platform_select.rs` (the `daemon` feature of the platform crate, zero tray crates), concrete
//! adapters come from the frozen WP-0 factories, and `agentchat-engine` does the work.

mod adapters;
mod compose;
mod platform_select;

use std::process::ExitCode;

use agentchat_brand::Brand;
use agentchat_platform_api::conformance::{Expectations, daemon_platform_conforms};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

/// Stderr of a detached daemon, in `state_dir` (no service manager keeps a journal for it).
const DAEMON_LOG_FILE: &str = "daemon.log";

#[derive(Debug, Parser)]
#[command(
    name = "agentchatd",
    version = agentchat_brand::RELEASE_VERSION,
    about = "Agent Chat daemon"
)]
struct Args {
    /// Team server URL (overrides the configured one).
    #[arg(long, env = "AGENTCHAT_SERVER")]
    server: Option<String>,
    /// Allow plain http:// server URLs (loopback / trusted LAN development only).
    #[arg(long, env = "AGENTCHAT_ALLOW_INSECURE_HTTP")]
    allow_insecure_http: bool,
    /// Spawn the daemon detached in its own process group and exit immediately (used by unmanaged self-update restarts).
    #[arg(long)]
    daemonize: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the daemon (default).
    Run,
    /// Check this machine's platform layer against the platform conformance suite.
    Conformance {
        /// Also check the desktop tray and notifications (runs `agentchat-tray --conformance`).
        #[arg(long)]
        desktop: bool,
    },
    /// Print Hyprland window rules for review popups (never edits your config).
    PrintHyprlandRules,
    /// Print the Linux polkit policy XML for OS confirmation of standing permissions.
    PrintPolkitPolicy,
    /// Print the directories and endpoint this daemon uses.
    Paths,
}

fn conformance_probe_endpoint(
    os: agentchat_platform_api::Os,
    daemon_socket_name: &str,
    runtime_dir: &std::path::Path,
    max_socket_path_bytes: usize,
    pid: u32,
) -> String {
    if os == agentchat_platform_api::Os::Windows {
        return format!("agentchat-conformance-{pid}");
    }
    let probe_dir = std::path::Path::new(daemon_socket_name)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| runtime_dir.to_path_buf(), std::path::Path::to_path_buf);
    let full = probe_dir.join(format!("conformance-{pid}.sock"));
    if max_socket_path_bytes > 0 && full.to_string_lossy().len() >= max_socket_path_bytes {
        probe_dir
            .join(format!("c-{pid}.sock"))
            .to_string_lossy()
            .into_owned()
    } else {
        full.to_string_lossy().into_owned()
    }
}

async fn conformance(brand: Brand, desktop: bool) -> Result<String, String> {
    let platform = platform_select::select_daemon_platform(&brand).map_err(|e| e.to_string())?;
    let socket_name = platform.paths.daemon_socket_name();
    let probe = conformance_probe_endpoint(
        platform.caps.os,
        &socket_name,
        &platform.paths.runtime_dir(),
        platform.caps.max_local_socket_path_bytes,
        std::process::id(),
    );
    let exp = Expectations::headless(probe);
    daemon_platform_conforms(&platform, &exp).await?;
    let mut report = format!(
        "daemon conformance OK: {:?}, sandbox {:?}",
        platform.caps.os,
        platform.sandbox.strength()
    );
    if desktop {
        let tray = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name(format!(
                "{}{}",
                brand.bin_tray,
                std::env::consts::EXE_SUFFIX
            ));
        let out = tokio::process::Command::new(&tray)
            .arg("--conformance")
            .output()
            .await
            .map_err(|e| format!("run {} (build it first): {e}", tray.display()))?;
        if !out.status.success() {
            return Err(format!(
                "desktop conformance failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        report.push('\n');
        report.push_str(String::from_utf8_lossy(&out.stdout).trim());
    }
    Ok(report)
}

async fn run(args: Args) -> Result<(), String> {
    let brand = Brand::CURRENT;
    match args.command.unwrap_or(Command::Run) {
        Command::Run => {
            if args.daemonize {
                let exe = std::env::current_exe()
                    .map_err(|e| format!("resolve current executable for --daemonize: {e}"))?;
                if args.server.is_none()
                    && !args.allow_insecure_http
                    && let Some(res) = platform_select::try_kickstart_macos_launchd(&brand, &exe)
                {
                    return res.map_err(|e| e.to_string());
                }
                let mut fwd_args = Vec::new();
                if let Some(ref server) = args.server {
                    fwd_args.push("--server".to_string());
                    fwd_args.push(server.clone());
                }
                if args.allow_insecure_http {
                    fwd_args.push("--allow-insecure-http".to_string());
                }
                let log = platform_select::select_daemon_platform(&brand)
                    .map(|p| p.paths.state_dir().join(DAEMON_LOG_FILE))
                    .ok();
                platform_select::spawn_detached_with_log(&exe, &fwd_args, log.as_deref())
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            let shutdown = CancellationToken::new();
            let stop = shutdown.clone();
            tokio::spawn(async move {
                platform_select::terminate_requested().await;
                stop.cancel();
            });
            compose::run(brand, args.server, args.allow_insecure_http, shutdown).await
        }
        Command::Conformance { desktop } => {
            println!("{}", conformance(brand, desktop).await?);
            Ok(())
        }
        Command::PrintHyprlandRules => match platform_select::hyprland_rules(&brand) {
            Some(rules) => {
                print!("{rules}");
                Ok(())
            }
            None => Err("Hyprland rules only apply to Linux desktops".to_string()),
        },
        Command::PrintPolkitPolicy => match platform_select::polkit_policy(&brand) {
            Some(policy) => {
                print!("{policy}");
                Ok(())
            }
            None => Err("Polkit policy only applies to Linux".to_string()),
        },
        Command::Paths => {
            let p = platform_select::select_daemon_platform(&brand).map_err(|e| e.to_string())?;
            println!("config   {}", p.paths.config_dir().display());
            println!("data     {}", p.paths.data_dir().display());
            println!("state    {}", p.paths.state_dir().display());
            println!("cache    {}", p.paths.cache_dir().display());
            println!("runtime  {}", p.paths.runtime_dir().display());
            println!("endpoint {}", p.paths.daemon_socket_name());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env(Brand::CURRENT.env_var("LOG"))
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(16)
        .thread_name("agentchat-rt")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("agentchatd: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agentchatd: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Args::command().debug_assert();
        assert!(
            Args::try_parse_from(["agentchatd"])
                .unwrap()
                .command
                .is_none()
        );
        assert!(
            Args::try_parse_from(["agentchatd", "--daemonize"])
                .unwrap()
                .daemonize
        );
        assert!(matches!(
            Args::try_parse_from(["agentchatd", "conformance", "--desktop"])
                .unwrap()
                .command,
            Some(Command::Conformance { desktop: true })
        ));
    }

    #[test]
    fn conformance_probe_uses_socket_parent_and_respects_darwin_sun_path_limit() {
        let runtime = std::path::Path::new(
            "/Users/alice/very/long/runtime/directory/that/would/exceed/darwin/sun/path/limit/run",
        );
        let probe = conformance_probe_endpoint(
            agentchat_platform_api::Os::Macos,
            "/Users/alice/.ac/d.sock",
            runtime,
            104,
            4242,
        );
        assert_eq!(probe, "/Users/alice/.ac/conformance-4242.sock");
        assert!(probe.len() < 104);

        // Falls back to runtime_dir when socket_name has no parent.
        let fallback = conformance_probe_endpoint(
            agentchat_platform_api::Os::Linux,
            "daemon.sock",
            std::path::Path::new("/run/user/1000"),
            108,
            7,
        );
        assert_eq!(fallback, "/run/user/1000/conformance-7.sock");

        // Windows keeps named-pipe probe naming.
        let win = conformance_probe_endpoint(
            agentchat_platform_api::Os::Windows,
            "agentchat-daemon-pipe",
            std::path::Path::new("C:/run"),
            256,
            99,
        );
        assert_eq!(win, "agentchat-conformance-99");
    }
}
