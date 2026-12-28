//! Binds MCP shims to the bots of a managed container.
//!
//! Bots in one container share a user, so nothing about a process says which bot it serves except
//! the `--grokbot=<name>` its owner put in that bot's MCP configuration. That flag is read from the
//! kernel's record of the connected process, never from anything the process sends (Law L9).

use agentchat_connector_api::ProcessRef;
use agentchat_connector_api::bots::{BotError, BotRegistry, DEFAULT_BOT_SLUG};
use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector, validate_bot_slug};

use crate::markers::{host_marker, read_markers};
use crate::mcp::{has_known_agent_ancestor, is_daemon_descendant};

const SLUG_FLAG: &str = "--grokbot=";
/// The flag without its value: malformed, but it still says the caller is meant to be a bot.
const BARE_SLUG_FLAG: &str = "--grokbot";
/// What an update or a backup may append to the file name of a binary that still runs.
const REPLACED_SUFFIXES: [&str; 4] = [" (deleted)", ".old", ".bak", ".tmp"];
/// `agentchat` options that may stand before the subcommand. Each takes a value.
const GLOBAL_OPTIONS: [&str; 2] = ["--endpoint", "--title"];
/// Host apps that own the sessions started inside them.
const DESKTOP_HOSTS: [&str; 9] = [
    "hc",
    "herdr",
    "herdr-core",
    "herdr-app",
    "Herdr",
    "paseo",
    "paseo.bin",
    "Paseo",
    "t3code",
];

/// Who a connecting process speaks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BotClaim {
    /// Not a bot's shim: bind it like on any other machine.
    NotABot,
    /// `shim` is false for the command line.
    Bot { slug: String, shim: bool },
    /// The command line without a bot name while several bots live here. Nothing is wrong: most
    /// subcommands are about the whole machine. It stays unbound.
    UnscopedCli,
    /// A bot's shim that does not say which bot, or names an impossible one. Never guess.
    Refused(&'static str),
    /// [`BotClaim::Refused`] because the bot list on disk could not be used.
    Failed { why: &'static str, error: BotError },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    Shim,
    Cli,
}

/// The `agentchat` subcommand in `cmdline`, past any global options. `None` when there is none or
/// an unknown option hides it.
fn cli_subcommand(cmdline: &[String]) -> Option<&str> {
    let mut args = cmdline.iter().skip(1).map(String::as_str);
    while let Some(arg) = args.next() {
        if GLOBAL_OPTIONS.contains(&arg) {
            args.next()?;
        } else if arg.starts_with('-') {
            let (name, _) = arg.split_once('=')?;
            if !GLOBAL_OPTIONS.contains(&name) {
                return None;
            }
        } else {
            return Some(arg);
        }
    }
    None
}

/// `file_name` as it was installed, before an update replaced or renamed the file under a running
/// process.
fn installed_name(mut file_name: &str) -> &str {
    while let Some(shorter) = REPLACED_SUFFIXES
        .iter()
        .find_map(|suffix| file_name.strip_suffix(suffix))
    {
        file_name = shorter;
    }
    file_name
}

/// The binary the kernel says is running, when it is one of ours that can serve a bot. The process
/// name decides when the file name does not.
fn caller_binary(proc: &ProcessInfo) -> Option<Caller> {
    let known = |name: &str| match name {
        "agentchat-mcp" => Some(Caller::Shim),
        "agentchat" => Some(Caller::Cli),
        _ => None,
    };
    proc.exe
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .and_then(|n| known(installed_name(n)))
        .or_else(|| known(proc.name.trim()))
}

/// What to call `proc` in a log line.
pub(crate) fn caller_label(proc: Option<&ProcessInfo>) -> &'static str {
    match proc.and_then(caller_binary) {
        Some(Caller::Shim) => "mcp_shim",
        Some(Caller::Cli) => "cli",
        None => "unknown",
    }
}

/// Whether an option in `cmdline` tries to name a bot, validly or not.
fn carries_slug_flag(cmdline: &[String]) -> bool {
    cmdline
        .iter()
        .skip(1)
        .take_while(|a| *a != "--")
        .any(|a| a == BARE_SLUG_FLAG || a.starts_with(SLUG_FLAG))
}

/// [`caller_binary`], except that a harness hook never speaks for a bot: it would vouch for tool
/// checks that a bot does not have.
fn caller_kind(proc: &ProcessInfo) -> Option<Caller> {
    let kind = caller_binary(proc)?;
    if kind == Caller::Cli && cli_subcommand(&proc.cmdline).is_none_or(|s| s == "hook") {
        return None;
    }
    Some(kind)
}

/// The one bot name among the options in `cmdline` (nothing after `--` is an option).
///
/// # Errors
/// The name is not a valid bot name or is not attached with `=`, or two different ones are given.
pub(crate) fn extract_grokbot_slug_from_cmdline(
    cmdline: &[String],
) -> Result<Option<&str>, &'static str> {
    let mut found = None;
    for arg in cmdline.iter().skip(1).take_while(|a| *a != "--") {
        if arg == BARE_SLUG_FLAG {
            return Err("use --grokbot=<name> with an equals sign");
        }
        let Some(slug) = arg.strip_prefix(SLUG_FLAG) else {
            continue;
        };
        validate_bot_slug(slug)?;
        if found.is_some_and(|seen| seen != slug) {
            return Err("two different bot names on one command line");
        }
        found = Some(slug);
    }
    Ok(found)
}

/// The bot `caller` names. On the command line only `inbox` has the option; anywhere else the same
/// text is part of a message.
fn named_bot(caller: &ProcessInfo, kind: Caller) -> Result<Option<&str>, &'static str> {
    if kind == Caller::Cli && cli_subcommand(&caller.cmdline) != Some("inbox") {
        return Ok(None);
    }
    extract_grokbot_slug_from_cmdline(&caller.cmdline)
}

/// Whether a coding harness or a desktop host app encloses the caller. Those sessions keep their
/// own identity and their own hook requirement, even inside a managed container.
fn is_enclosed(inspector: &dyn ProcessInspector, ancestry: &[ProcessInfo]) -> bool {
    has_known_agent_ancestor(ancestry)
        || ancestry.iter().any(|p| {
            DESKTOP_HOSTS.contains(&p.name.trim())
                || host_marker(&read_markers(inspector, p.pid)).is_some()
        })
}

/// Decides which bot `peer` serves. A shim registers the bot it names, or `default` as the first
/// one; the command line only ever joins a bot that exists.
pub(crate) fn resolve_bot(
    inspector: &dyn ProcessInspector,
    peer: Pid,
    self_proc: Option<ProcessRef>,
    registry: &BotRegistry,
) -> BotClaim {
    let ancestry = inspector.ancestry(peer);
    let Some(caller) = ancestry.first() else {
        return BotClaim::NotABot;
    };
    if is_daemon_descendant(&ancestry, self_proc) || is_enclosed(inspector, &ancestry) {
        return BotClaim::NotABot;
    }
    if caller_binary(caller).is_none() {
        // A renamed shim must not get a private, forever empty inbox instead of its bot's.
        return if carries_slug_flag(&caller.cmdline) {
            BotClaim::Refused("unrecognized binary carrying --grokbot")
        } else {
            BotClaim::NotABot
        };
    }
    if caller.cmdline.is_empty() {
        return BotClaim::Refused("the command line is unreadable");
    }
    let Some(kind) = caller_kind(caller) else {
        return BotClaim::NotABot;
    };
    let named = match named_bot(caller, kind) {
        Ok(named) => named,
        Err(why) => return BotClaim::Refused(why),
    };
    let known = match registry.list() {
        Ok(known) => known,
        Err(error) => {
            return BotClaim::Failed {
                why: "the bot list is unreadable",
                error,
            };
        }
    };
    let slug = match (named, known.as_slice(), kind) {
        (Some(slug), _, Caller::Cli) if !known.iter().any(|k| k == slug) => {
            return BotClaim::Refused("no such bot");
        }
        (Some(slug), _, _) => slug,
        (None, [only], _) => only,
        (None, [], Caller::Shim) => DEFAULT_BOT_SLUG,
        (None, [], Caller::Cli) => return BotClaim::NotABot,
        (None, _, Caller::Cli) => return BotClaim::UnscopedCli,
        (None, _, Caller::Shim) => {
            return BotClaim::Refused("several bots live here; add --grokbot=<name>");
        }
    };
    if kind == Caller::Shim
        && let Err(error) = registry.add(slug)
    {
        return BotClaim::Failed {
            why: "the bot could not be registered",
            error,
        };
    }
    BotClaim::Bot {
        slug: slug.to_string(),
        shim: kind == Caller::Shim,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use agentchat_testkit::FakeProcessInspector;

    use super::*;

    fn cmdline(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn slug_comes_only_from_one_valid_flag() {
        for (args, want) in [
            (&["agentchat-mcp"][..], Ok(None)),
            (&["agentchat-mcp", "--grokbot=it-bot"], Ok(Some("it-bot"))),
            (
                &["agentchat-mcp", "--grokbot=a", "--grokbot=a"],
                Ok(Some("a")),
            ),
            // `argv[0]` is chosen by whoever started the process, not by its options.
            (&["--grokbot=it-bot"], Ok(None)),
            (
                &["agentchat", "ask", "Bob", "--", "--grokbot=other"],
                Ok(None),
            ),
        ] {
            assert_eq!(extract_grokbot_slug_from_cmdline(&cmdline(args)), want);
        }
        for args in [
            &["agentchat-mcp", "--grokbot="][..],
            &["agentchat-mcp", "--grokbot=../x"],
            &["agentchat-mcp", "--grokbot=Up"],
            &["agentchat-mcp", "--grokbot=a", "--grokbot=b"],
            &["agentchat-mcp", "--grokbot", "it-bot"],
        ] {
            assert!(extract_grokbot_slug_from_cmdline(&cmdline(args)).is_err());
        }
    }

    fn process(name: &str, args: &[&str]) -> ProcessInfo {
        ProcessInfo {
            pid: Pid(100),
            parent: None,
            started_at_ms: 1,
            name: name.into(),
            exe: None,
            cwd: None,
            cmdline: cmdline(args),
        }
    }

    #[test]
    fn a_harness_hook_never_speaks_for_a_bot_wherever_the_subcommand_stands() {
        for args in [
            &["agentchat", "hook", "claude", "PreToolUse"][..],
            &["agentchat", "--title", "x", "hook", "claude", "PreToolUse"],
            &["agentchat", "--title=x", "hook", "claude", "Stop"],
            &["agentchat", "--endpoint", "/s", "--title", "inbox", "hook"],
            &["agentchat", "--endpoint=/s", "hook"],
            &["agentchat", "--unknown", "inbox", "hook"],
            &["agentchat", "--title"],
            &["agentchat"],
        ] {
            assert!(
                caller_kind(&process("agentchat", args)).is_none(),
                "{args:?}"
            );
        }
        for args in [
            &["agentchat", "inbox", "--has-unread"][..],
            &["agentchat", "--title", "hook", "inbox"],
        ] {
            assert!(
                caller_kind(&process("agentchat", args)) == Some(Caller::Cli),
                "{args:?}"
            );
        }
    }

    #[test]
    fn a_name_inside_a_message_is_not_an_option() {
        let ask = process("agentchat", &["agentchat", "ask", "Bob", "--grokbot=other"]);
        assert_eq!(named_bot(&ask, Caller::Cli), Ok(None));
        let inbox = process("agentchat", &["agentchat", "inbox", "--grokbot=it-bot"]);
        assert_eq!(named_bot(&inbox, Caller::Cli), Ok(Some("it-bot")));
    }

    /// A state directory of its own with `bots` registered.
    struct State(PathBuf, BotRegistry);

    impl State {
        fn with(test: &str, bots: &[&str]) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "agentchat-managed-unit-{}-{test}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let registry = BotRegistry::new(&dir);
            for bot in bots {
                registry.add(bot).unwrap();
            }
            Self(dir, registry)
        }

        /// Resolves `caller` as a child of `parent`.
        fn claim_under(&self, parent: &str, mut caller: ProcessInfo) -> BotClaim {
            let table = FakeProcessInspector::default();
            let mut above = process(parent, &[parent]);
            above.pid = Pid(10);
            caller.parent = Some(above.pid);
            let pid = caller.pid;
            table.insert(above, BTreeMap::new());
            table.insert(caller, BTreeMap::new());
            resolve_bot(&table, pid, None, &self.1)
        }

        fn claim(&self, caller: ProcessInfo) -> BotClaim {
            self.claim_under("bot-runtime", caller)
        }
    }

    impl Drop for State {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn shim_of(slug: &str) -> BotClaim {
        BotClaim::Bot {
            slug: slug.into(),
            shim: true,
        }
    }

    #[test]
    fn with_several_bots_the_command_line_stays_unscoped_and_a_shim_is_refused() {
        let state = State::with("several", &["it-bot", "lead"]);
        for args in [
            &["agentchat", "status"][..],
            &["agentchat", "doctor"],
            &["agentchat", "grokbot", "status"],
            &["agentchat", "update"],
            &["agentchat", "inbox"],
            &["agentchat", "ask", "Bob", "--grokbot=lead"],
        ] {
            let claim = state.claim(process("agentchat", args));
            assert_eq!(claim, BotClaim::UnscopedCli, "{args:?}");
        }
        assert_eq!(
            state.claim(process(
                "agentchat",
                &["agentchat", "inbox", "--grokbot=it-bot"]
            )),
            BotClaim::Bot {
                slug: "it-bot".into(),
                shim: false
            }
        );
        for (name, args) in [
            ("agentchat", &["agentchat", "inbox", "--grokbot=nosuch"][..]),
            ("agentchat", &["agentchat", "inbox", "--grokbot=Bad"]),
            ("agentchat", &[]),
            ("agentchat-mcp", &["agentchat-mcp"]),
            ("agentchat-mcp", &["agentchat-mcp", "--grokbot", "it-bot"]),
        ] {
            let claim = state.claim(process(name, args));
            assert!(
                matches!(claim, BotClaim::Refused(_)),
                "{name} {args:?}: {claim:?}"
            );
        }
        assert_eq!(
            state.claim(process(
                "agentchat",
                &["agentchat", "hook", "claude", "Stop"]
            )),
            BotClaim::NotABot
        );
    }

    #[test]
    fn a_replaced_or_renamed_shim_is_still_its_bot() {
        let state = State::with("replaced", &["it-bot", "lead"]);
        for (exe, name) in [
            ("/b/agentchat-mcp", "agentchat-mcp"),
            ("/b/agentchat-mcp (deleted)", "agentchat-mcp"),
            ("/b/agentchat-mcp.old", "agentchat-mcp"),
            // The file name alone is enough, and so is the process name alone.
            ("/b/agentchat-mcp.old", "renamed"),
            ("/b/agentchat-mcp.bak (deleted)", "renamed"),
            ("/b/agentchat-mcp.tmp", "renamed"),
            ("/b/.agentchat-old/tx1/agentchat-mcp (deleted)", "renamed"),
            ("/b/3f9a1c", "agentchat-mcp"),
            ("/b/3f9a1c (deleted)", "agentchat-mcp\n"),
        ] {
            let mut shim = process(name, &["agentchat-mcp", "--grokbot=it-bot"]);
            shim.exe = Some(exe.into());
            assert_eq!(caller_label(Some(&shim)), "mcp_shim", "{exe} {name}");
            assert_eq!(state.claim(shim), shim_of("it-bot"), "{exe} {name}");
        }
        // The file name wins when both are known.
        let mut cli = process("agentchat-mcp", &["agentchat", "status"]);
        cli.exe = Some("/b/agentchat".into());
        assert_eq!(state.claim(cli), BotClaim::UnscopedCli);
    }

    #[test]
    fn an_unknown_binary_that_names_a_bot_is_refused_unless_a_harness_owns_it() {
        let state = State::with("unknown", &["it-bot"]);
        let unknown = |args: &[&str]| {
            let mut p = process("my-shim", args);
            p.exe = Some("/b/my-shim".into());
            p
        };
        for args in [
            &["my-shim", "--grokbot=it-bot"][..],
            &["my-shim", "--grokbot", "it-bot"],
            &["my-shim", "--grokbot="],
        ] {
            assert_eq!(
                state.claim(unknown(args)),
                BotClaim::Refused("unrecognized binary carrying --grokbot"),
                "{args:?}"
            );
            assert_eq!(
                state.claim_under("claude", unknown(args)),
                BotClaim::NotABot,
                "{args:?}"
            );
        }
        for args in [
            &["my-shim"][..],
            &["my-shim", "--grokbots=x"],
            &["my-shim", "--", "--grokbot=it-bot"],
        ] {
            assert_eq!(state.claim(unknown(args)), BotClaim::NotABot, "{args:?}");
        }
    }

    #[test]
    fn a_damaged_bot_list_refuses_everyone_and_says_why() {
        let state = State::with("damaged", &["it-bot"]);
        std::fs::write(state.0.join("grokbot/bots.json"), "damaged").unwrap();
        let claim = state.claim(process("agentchat-mcp", &["agentchat-mcp"]));
        assert!(
            matches!(
                claim,
                BotClaim::Failed {
                    error: BotError::Damaged(_),
                    ..
                }
            ),
            "{claim:?}"
        );
    }

    #[test]
    fn macos_desktop_hosts_are_treated_as_enclosed() {
        let state = State::with("macos-hosts", &["it-bot"]);
        for host in ["herdr-core", "herdr-app", "Herdr", "Paseo"] {
            assert_eq!(
                state.claim_under(host, process("agentchat-mcp", &["agentchat-mcp"])),
                BotClaim::NotABot,
                "{host} must be recognized as an enclosing desktop host"
            );
        }
    }
}
