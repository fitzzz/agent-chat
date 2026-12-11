#![forbid(unsafe_code)]

//! `agentchat-mock-model` CLI: `serve` (the $0 MockModel), `replay` (Tier-1 fixture coverage
//! gate), and `live` (Tier-2 contract run against real installed harness binaries).

use std::path::PathBuf;
use std::process::ExitCode;

use agentchat_mock_model::live::{LiveConfig, VerificationStatus, run_live};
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
        /// Fail with non-zero exit if any harness check or certification is `not_verified`
        /// (for nightly CI gating).
        #[arg(long)]
        strict: bool,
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
                ..MockModelConfig::default()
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
        Command::Live {
            report,
            timeout_ms,
            strict,
        } => {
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
                let status = match r.status {
                    VerificationStatus::Pass => "PASS".to_string(),
                    VerificationStatus::Fail if !r.missing.is_empty() => {
                        format!("FAIL (missing: {})", r.missing.join(", "))
                    }
                    VerificationStatus::Fail => {
                        format!("FAIL ({})", r.notes.join("; "))
                    }
                    VerificationStatus::NotVerified => {
                        let detail = if r.notes.is_empty() {
                            "unverified".to_string()
                        } else {
                            r.notes.join("; ")
                        };
                        format!("NOT_VERIFIED ({detail})")
                    }
                };
                println!(
                    "{:<12} {:<28} {status}",
                    r.connector_id,
                    r.version.clone().unwrap_or_default()
                );
            }
            for cert in &result.certifications {
                let label = match cert.status {
                    VerificationStatus::Pass => "PASS",
                    VerificationStatus::Fail => "FAIL",
                    VerificationStatus::NotVerified => "NOT_VERIFIED",
                };
                println!("cert {:<22} {:<12} {}", cert.name, label, cert.detail);
            }
            println!(
                "overall: {} (report written to {})",
                result.overall_status,
                report.display()
            );
            result.evaluate(strict)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_subcommand_parses_strict_flag() {
        let default_cli = Cli::try_parse_from(["agentchat-mock-model", "live"]).unwrap();
        assert!(matches!(
            default_cli.command,
            Command::Live { strict: false, .. }
        ));
        let strict_cli = Cli::try_parse_from(["agentchat-mock-model", "live", "--strict"]).unwrap();
        assert!(matches!(
            strict_cli.command,
            Command::Live { strict: true, .. }
        ));
    }
}
