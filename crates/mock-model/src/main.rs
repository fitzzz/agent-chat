#![forbid(unsafe_code)]

//! `agentchat-mock-model` CLI: `serve` (the $0 MockModel), `replay` (Tier-1 fixture coverage
//! gate), and `live` (Tier-2 contract run against real installed harness binaries).

use std::path::PathBuf;
use std::process::ExitCode;

use agentchat_mock_model::live::{LiveConfig, run_live};
use agentchat_mock_model::{MockModelConfig, Scenario, check_fixture_tree, start_mock_server};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "agentchat-mock-model",
    about = "$0 MockModel + connector contract runner"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the mock Anthropic/OpenAI API on a loopback address until interrupted.
    Serve {
        #[arg(long, default_value = "127.0.0.1:0")]
        addr: String,
        /// JSON scenario file (`{"name":..,"turns":[{"type":"tool_use",..}]}`).
        #[arg(long)]
        scenario: Option<PathBuf>,
    },
    /// Tier-1: verify every connectors/<id>/fixtures directory parses and is complete.
    Replay {
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Tier-2: run real installed harness binaries against MockModel and write a report.
    Live {
        #[arg(long, default_value = "target/contract/compat-report.json")]
        report: PathBuf,
        #[arg(long, default_value_t = 20_000)]
        timeout_ms: u64,
    },
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Serve { addr, scenario } => {
            let scenario = match scenario {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                    serde_json::from_str(&raw).map_err(|e| e.to_string())?
                }
                None => Scenario::inbox_then_reply(),
            };
            let handle = start_mock_server(MockModelConfig {
                bind_addr: addr,
                scenario,
            })
            .await
            .map_err(|e| e.to_string())?;
            println!(
                "MockModel listening on {} ($0.00 per call)",
                handle.base_url()
            );
            tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
            handle.shutdown().await;
            Ok(())
        }
        Command::Replay { root } => {
            let tree = check_fixture_tree(&root).map_err(|e| e.to_string())?;
            for (id, n) in &tree {
                println!("tier-1 fixtures OK: {id} ({n} scenarios)");
            }
            Ok(())
        }
        Command::Live { report, timeout_ms } => {
            let cfg = LiveConfig {
                timeout_ms,
                ..LiveConfig::default()
            };
            let result = run_live(cfg).await.map_err(|e| e.to_string())?;
            if let Some(parent) = report.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let json = serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?;
            std::fs::write(&report, json).map_err(|e| e.to_string())?;
            for r in &result.results {
                let status = match (r.found, r.surface_ok) {
                    (false, _) => "skipped (not installed)".to_string(),
                    (true, Some(false)) => {
                        format!("SURFACE DRIFT: missing {}", r.missing.join(", "))
                    }
                    (true, _) if !r.notes.is_empty() => {
                        format!("NOT VERIFIED: {}", r.notes.join("; "))
                    }
                    (true, _) => "ok".to_string(),
                };
                println!(
                    "{:<12} {:<28} {status}",
                    r.connector_id,
                    r.version.clone().unwrap_or_default()
                );
            }
            println!("report written to {}", report.display());
            if result.suggested_compat_entries.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "{} step-down compat entr(y/ies) suggested",
                    result.suggested_compat_entries.len()
                ))
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
