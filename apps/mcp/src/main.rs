#![forbid(unsafe_code)]

//! `agentchat-mcp`: a stdio MCP server exposing Agent Chat's tools to any MCP-capable agent
//! harness. It is a thin, OS-agnostic shim over local IPC: it connects lazily (fast spawn), never
//! accepts a caller-session argument (Law L9), frames all peer-authored text as untrusted data,
//! and supports live cross-client wakeups via SEP-2663 Tasks, `--park background`, or opt-in
//! `--claude-channel`.

mod daemon;
mod fallback_copy;
mod profile;
mod room;
mod tools;
mod wake;

use std::process::ExitCode;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_portable::{PortableIpc, PortablePaths};
use rmcp::ServiceExt as _;

use crate::daemon::{DaemonClient, DaemonTarget, shim_context};
use crate::profile::{CliOptions, ParkMode, USAGE};
use crate::tools::{ALL_TOOL_NAMES, AgentChatMcp, TOOL_NAMES};

async fn serve(opts: CliOptions) -> Result<(), String> {
    let brand = Brand::CURRENT;
    let paths = PortablePaths::for_brand(&brand).map_err(|e| e.to_string())?;
    let endpoint = std::env::var(brand.env_var("ENDPOINT")).ok();
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let shim = shim_context(|k| std::env::var(k).ok(), cwd);
    let target = DaemonTarget::local(
        Arc::new(PortableIpc),
        &paths,
        endpoint.as_deref(),
        shim,
        opts.grokbot_slug.is_some() || opts.auto_start_daemon,
    );
    let client = DaemonClient::new(target).with_expected_grokbot_slug(opts.grokbot_slug.clone());
    let server = AgentChatMcp::with_options(Arc::new(client), opts)
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| format!("MCP handshake failed: {e}"))?;
    server
        .waiting()
        .await
        .map(drop)
        .map_err(|e| format!("MCP server stopped: {e}"))
}

fn main() -> ExitCode {
    let opts = match CliOptions::parse(std::env::args().skip(1), |k| std::env::var(k).ok()) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("agentchat-mcp: {e}");
            return ExitCode::FAILURE;
        }
    };
    if opts.show_help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if opts.show_version {
        println!(
            "{} {}",
            Brand::CURRENT.bin_mcp,
            agentchat_brand::RELEASE_VERSION
        );
        return ExitCode::SUCCESS;
    }
    if opts.list_tools {
        let park = if opts.park_background {
            ParkMode::Background
        } else {
            ParkMode::Inline
        };
        let tools = AgentChatMcp::tools_for_park(park);
        let expected_len = if park == ParkMode::Inline {
            TOOL_NAMES.len()
        } else {
            ALL_TOOL_NAMES.len()
        };
        debug_assert_eq!(tools.len(), expected_len);
        match serde_json::to_string_pretty(&tools) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("agentchat-mcp: {e}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }
    // stdout carries the MCP protocol; logs go to stderr only.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env(Brand::CURRENT.env_var("LOG"))
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("agentchat-mcp: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(opts)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agentchat-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
