#![forbid(unsafe_code)]

//! `agentchat-mcp`: a stdio MCP server exposing Agent Chat's six tools to any MCP-capable agent
//! harness. It is a thin, OS-agnostic shim over local IPC: it connects lazily (fast spawn), never
//! accepts a caller-session argument, and frames all peer-authored text as untrusted data.

mod daemon;
mod tools;

use std::process::ExitCode;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_portable::{PortableIpc, PortablePaths};
use rmcp::ServiceExt as _;

use crate::daemon::{DaemonClient, DaemonTarget, shim_context};
use crate::tools::{AgentChatMcp, TOOL_NAMES};

async fn serve() -> Result<(), String> {
    let brand = Brand::CURRENT;
    let paths = PortablePaths::for_brand(&brand).map_err(|e| e.to_string())?;
    let endpoint = std::env::var(brand.env_var("ENDPOINT")).ok();
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let shim = shim_context(|k| std::env::var(k).ok(), cwd);
    let target = DaemonTarget::local(Arc::new(PortableIpc), &paths, endpoint.as_deref(), shim);
    let server = AgentChatMcp::new(Arc::new(DaemonClient::new(target)))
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
    if std::env::args().any(|a| a == "--list-tools") {
        let tools = AgentChatMcp::tools();
        debug_assert_eq!(tools.len(), TOOL_NAMES.len());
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
    match runtime.block_on(serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agentchat-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
