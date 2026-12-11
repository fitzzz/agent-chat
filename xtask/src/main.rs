#![forbid(unsafe_code)]

mod arch;
mod brand;
mod contracts;
mod stubs;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "xtask",
    about = "agent-chat workspace maintenance & architecture verification"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum BrandAction {
    Check,
    Generate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum StubsAction {
    Report,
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
        /// Action: `check` (read-only) or `generate` (writes brand.ts)
        #[arg(value_enum, default_value_t = BrandAction::Check)]
        action: BrandAction,
    },
    /// Report remaining typed NotImplemented("WP-n") stubs across workspace
    Stubs {
        /// Sub-action (`report`)
        #[arg(value_enum, default_value_t = StubsAction::Report)]
        action: StubsAction,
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
            let check = matches!(action, BrandAction::Check);
            brand::run(&root, check)?;
        }
        Command::Stubs {
            action: StubsAction::Report,
            wp,
        } => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misspelled_brand_and_stubs_actions_are_rejected() {
        // TC-60: typo like `brand chek` must error instead of silently writing brand.ts.
        assert!(Cli::try_parse_from(["xtask", "brand", "chek"]).is_err());
        assert!(Cli::try_parse_from(["xtask", "stubs", "typo"]).is_err());
        assert!(matches!(
            Cli::try_parse_from(["xtask", "brand", "check"])
                .unwrap()
                .command,
            Command::Brand {
                action: BrandAction::Check
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["xtask", "brand", "generate"])
                .unwrap()
                .command,
            Command::Brand {
                action: BrandAction::Generate
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["xtask", "brand"]).unwrap().command,
            Command::Brand {
                action: BrandAction::Check
            }
        ));
    }
}
