#![forbid(unsafe_code)]

mod arch;
mod brand;
mod contracts;
mod stubs;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "xtask",
    about = "agent-chat workspace maintenance & architecture verification"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Enforce Rules A1-A14 (ring DAG, 3-target Linux ban, quarantines, licenses, lock hash)
    ArchCheck {
        /// Run built-in negative self-tests proving rules fail on violations
        #[arg(long)]
        self_test: bool,
    },
    /// Generate or verify committed JSON Schemas and TypeScript contract definitions
    Contracts {
        /// Verify generated outputs match committed files without writing
        #[arg(long)]
        check: bool,
    },
    /// Generate or verify frontend brand token module from brand.toml
    Brand {
        /// Action: `generate` or `check`
        #[arg(default_value = "check")]
        action: String,
    },
    /// Report remaining typed NotImplemented("WP-n") stubs across workspace
    Stubs {
        /// Sub-action (`report`)
        #[arg(default_value = "report")]
        action: String,
        /// Optional filter (e.g. WP-1)
        #[arg(long)]
        wp: Option<String>,
    },
}

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("xtask manifest has no parent directory"))
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let root = workspace_root()?;
    match cli.command {
        Command::ArchCheck { self_test } => {
            if self_test {
                arch::run_self_tests()?;
            } else {
                arch::run_arch_check(&root)?;
            }
        }
        Command::Contracts { check } => {
            contracts::run(&root, check)?;
        }
        Command::Brand { action } => {
            let check = action == "check";
            brand::run(&root, check)?;
        }
        Command::Stubs { action: _, wp } => {
            stubs::run(&root, wp.as_deref())?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
