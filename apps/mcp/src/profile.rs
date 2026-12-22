//! Per-client parking profile negotiation (`Task` > `Background` > `Inline`) and CLI options.

use rmcp::service::{RequestContext, RoleServer};

/// How `agentchat-mcp` parks long-running waits (`ask` and `listen`) for the current client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParkMode {
    /// Negotiated per request via `io.modelcontextprotocol/tasks` (SEP-2663).
    Task,
    /// Explicit client config `--park background` (e.g. Antigravity `tools.listen.background: "always"`).
    Background,
    /// Foreground-only client: hide `listen`, keep `ask` bounded inline.
    Inline,
}

/// Concise usage string printed by `--help` / `-h`.
pub const USAGE: &str = "\
agentchat-mcp: stdio MCP server for Agent Chat

Usage: agentchat-mcp [OPTIONS]

Options:
      --park <MODE>       Parking mode: background or inline (env: AGENTCHAT_MCP_PARK)
      --claude-channel    Enable opt-in Claude development channel push (env: AGENTCHAT_MCP_CLAUDE_CHANNEL=1)
      --list-tools        Print advertised MCP tool definitions as JSON and exit
  -V, --version           Print version and exit
  -h, --help              Print help and exit";

/// CLI and environment configuration for `agentchat-mcp`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CliOptions {
    /// `--park background` or `AGENTCHAT_MCP_PARK=background`.
    pub park_background: bool,
    /// `--claude-channel` or `AGENTCHAT_MCP_CLAUDE_CHANNEL=1`.
    pub claude_channel: bool,
    /// `--list-tools`: print tool JSON and exit.
    pub list_tools: bool,
    /// `--version` / `-V`: print version string and exit.
    pub show_version: bool,
    /// `--help` / `-h`: print usage text and exit.
    pub show_help: bool,
    /// `--grokbot=<slug>`: the bot this shim serves. Hidden from [`USAGE`]; the daemon reads the
    /// flag from the kernel's view of our command line, so here it only means "start the daemon
    /// when it is not running".
    pub grokbot_slug: Option<String>,
    /// `--auto-start-daemon` or `AGENTCHAT_AUTO_START_DAEMON=1`: start the daemon when it is not
    /// running, even if the install did not record that it should be.
    pub auto_start_daemon: bool,
}

/// `^[a-z0-9][a-z0-9-]{0,31}$`
fn is_bot_slug(slug: &str) -> bool {
    slug.len() <= 32
        && !slug.starts_with('-')
        && !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl CliOptions {
    /// Parse CLI arguments and environment variables.
    ///
    /// # Errors
    /// Returns an error message when `--park` has no value, or when `--grokbot=` names no valid
    /// bot or two different ones: guessing would connect this shim as some other bot.
    pub fn parse<I, S>(args: I, env_lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut opts = Self::default();
        if let Some(park) = env_lookup("AGENTCHAT_MCP_PARK") {
            match park.trim().to_ascii_lowercase().as_str() {
                "" | "inline" => opts.park_background = false,
                "background" => opts.park_background = true,
                other => {
                    // Rollback tolerance (`fable-25`, Invariant U11): warn to stderr and fall back
                    // to safe default (`inline`) rather than failing startup on future park modes.
                    eprintln!(
                        "agentchat-mcp: ignoring unknown AGENTCHAT_MCP_PARK={other:?}; defaulting to inline"
                    );
                    opts.park_background = false;
                }
            }
        }
        if let Some(ch) = env_lookup("AGENTCHAT_MCP_CLAUDE_CHANNEL") {
            opts.claude_channel = is_truthy(&ch);
        }
        if let Some(auto) = env_lookup("AGENTCHAT_AUTO_START_DAEMON") {
            opts.auto_start_daemon = is_truthy(&auto);
        }

        let mut iter = args.into_iter().peekable();
        while let Some(arg) = iter.next() {
            let a = arg.as_ref();
            match a {
                "--list-tools" => opts.list_tools = true,
                "--claude-channel" => opts.claude_channel = true,
                "--auto-start-daemon" => opts.auto_start_daemon = true,
                "-V" | "--version" => opts.show_version = true,
                "-h" | "--help" => opts.show_help = true,
                "--park" => {
                    let Some(val) = iter.next() else {
                        return Err("--park requires a value (`background` or `inline`)".into());
                    };
                    match val.as_ref() {
                        "background" => opts.park_background = true,
                        "inline" => opts.park_background = false,
                        other => {
                            eprintln!(
                                "agentchat-mcp: ignoring unknown --park {other:?}; defaulting to inline"
                            );
                            opts.park_background = false;
                        }
                    }
                }
                s if s.starts_with("--park=") => match &s["--park=".len()..] {
                    "background" => opts.park_background = true,
                    "inline" => opts.park_background = false,
                    other => {
                        eprintln!(
                            "agentchat-mcp: ignoring unknown --park={other:?}; defaulting to inline"
                        );
                        opts.park_background = false;
                    }
                },
                "--grokbot" => {
                    return Err(
                        "--grokbot needs a bot name in the same argument, as in --grokbot=it-bot"
                            .into(),
                    );
                }
                s if s.starts_with("--grokbot=") => {
                    let slug = &s["--grokbot=".len()..];
                    if !is_bot_slug(slug) {
                        return Err(format!(
                            "--grokbot={slug} is not a valid bot name (use 1 to 32 lowercase letters, digits or hyphens, not starting with a hyphen)"
                        ));
                    }
                    if opts
                        .grokbot_slug
                        .as_deref()
                        .is_some_and(|seen| seen != slug)
                    {
                        return Err("--grokbot= was given twice with different names".into());
                    }
                    opts.grokbot_slug = Some(slug.to_string());
                }
                other => {
                    // Rollback tolerance (`fable-25`, Invariant U11): warn to stderr and ignore
                    // unknown future flags without consuming a following argument (future flags
                    // that carry values MUST use `--flag=value` syntax).
                    eprintln!("agentchat-mcp: ignoring unknown option {other}");
                }
            }
        }
        Ok(opts)
    }
}

/// Resolve the parking mode for a request using per-request (or session) client capabilities.
#[must_use]
pub fn resolve_park(ctx: &RequestContext<RoleServer>, opts: &CliOptions) -> ParkMode {
    if ctx
        .client_capabilities()
        .is_some_and(|c| c.supports_tasks())
    {
        ParkMode::Task
    } else if opts.park_background {
        ParkMode::Background
    } else {
        ParkMode::Inline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_options_parse_flags_and_env() {
        let none = |_k: &str| None;
        assert_eq!(
            CliOptions::parse(["--park", "background", "--claude-channel"], none).unwrap(),
            CliOptions {
                park_background: true,
                claude_channel: true,
                list_tools: false,
                show_version: false,
                show_help: false,
                ..CliOptions::default()
            }
        );
        assert_eq!(
            CliOptions::parse(["--park=inline", "--list-tools"], |k| match k {
                "AGENTCHAT_MCP_PARK" => Some("background".into()),
                "AGENTCHAT_MCP_CLAUDE_CHANNEL" => Some("1".into()),
                _ => None,
            })
            .unwrap(),
            CliOptions {
                park_background: false,
                claude_channel: true,
                list_tools: true,
                show_version: false,
                show_help: false,
                ..CliOptions::default()
            }
        );
        for flag in ["--version", "-V"] {
            let parsed = CliOptions::parse([flag], none).unwrap();
            assert!(parsed.show_version, "{flag} must set show_version");
            assert!(!parsed.show_help);
        }
        for flag in ["--help", "-h"] {
            let parsed = CliOptions::parse([flag], none).unwrap();
            assert!(parsed.show_help, "{flag} must set show_help");
            assert!(!parsed.show_version);
        }
        assert!(
            !USAGE.contains('\u{2014}'),
            "USAGE must contain zero em dashes"
        );
        assert!(USAGE.contains("--version"));
        assert!(USAGE.contains("--help"));
        // Rollback tolerance (`fable-25`): unknown `--park` values warn and fall back to inline,
        // and unknown future flags warn without swallowing adjacent arguments.
        let unknown_park = CliOptions::parse(["--park", "future_mode"], none).unwrap();
        assert!(!unknown_park.park_background);
        let unknown_park_eq = CliOptions::parse(["--park=future_mode"], none).unwrap();
        assert!(!unknown_park_eq.park_background);
        let unknown_env = CliOptions::parse(["--claude-channel"], |k| {
            (k == "AGENTCHAT_MCP_PARK").then(|| "future_mode".into())
        })
        .unwrap();
        assert!(!unknown_env.park_background);
        assert!(unknown_env.claude_channel);

        let parsed = CliOptions::parse(
            ["--future-flag", "--future-eq=123", "--park", "background"],
            none,
        )
        .unwrap();
        assert!(parsed.park_background);
        assert!(!parsed.claude_channel);

        // Missing value for `--park` itself is still a syntax error.
        assert!(CliOptions::parse(["--park"], none).is_err());
    }

    #[test]
    fn grokbot_flag_takes_one_strict_name() {
        let none = |_k: &str| None;
        let parse = |args: &[&str]| CliOptions::parse(args.iter().copied(), none);
        let longest = "a".repeat(32);
        for slug in ["it-bot", "0", "lead-reassignment", longest.as_str()] {
            let opts = parse(&[&format!("--grokbot={slug}")]).unwrap();
            assert_eq!(opts.grokbot_slug.as_deref(), Some(slug));
            assert!(!opts.auto_start_daemon);
        }
        let too_long = "a".repeat(33);
        for slug in [
            "", "-bot", "It-Bot", "it_bot", "it bot", "../x", "b\u{f6}t", &too_long,
        ] {
            assert!(parse(&[&format!("--grokbot={slug}")]).is_err(), "{slug:?}");
        }
        assert!(parse(&["--grokbot=a", "--grokbot=a"]).is_ok());
        assert!(parse(&["--grokbot=a", "--grokbot=b"]).is_err());
        // Only the single-token form exists. Ignoring a separate name would run this bot unnamed.
        let err = parse(&["agentchat-mcp", "--grokbot", "it-bot"]).unwrap_err();
        assert!(err.contains("--grokbot=it-bot"), "{err}");
    }

    #[test]
    fn auto_start_is_opt_in_and_neither_flag_is_advertised() {
        let none = |_k: &str| None;
        assert_eq!(
            CliOptions::parse(Vec::<String>::new(), none).unwrap(),
            CliOptions::default()
        );
        let flag = CliOptions::parse(["--auto-start-daemon"], none).unwrap();
        assert!(flag.auto_start_daemon);
        for (value, want) in [("1", true), ("true", true), ("0", false), ("", false)] {
            let env = CliOptions::parse(Vec::<String>::new(), |k| {
                (k == "AGENTCHAT_AUTO_START_DAEMON").then(|| value.to_string())
            })
            .unwrap();
            assert_eq!(env.auto_start_daemon, want, "{value:?}");
        }
        assert!(!USAGE.to_ascii_lowercase().contains("grokbot"));
        assert!(!USAGE.contains("auto-start"));
        assert!(!USAGE.contains(['\u{2013}', '\u{2014}']));
    }
}
