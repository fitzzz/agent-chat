//! Binds MCP shims to the bots of a managed container.
//!
//! Bots in one container share a user, so nothing about a process says which bot it serves except
//! the `--grokbot=<name>` its owner put in that bot's MCP configuration. That flag is read from the
//! kernel's record of the connected process, never from anything the process sends (Law L9).

use agentchat_connector_api::ProcessRef;
use agentchat_connector_api::bots::{BotRegistry, DEFAULT_BOT_SLUG};
use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector, validate_bot_slug};

use crate::markers::{host_marker, read_markers};
use crate::mcp::{has_known_agent_ancestor, is_daemon_descendant};

const SLUG_FLAG: &str = "--grokbot=";
/// `agentchat` options that may stand before the subcommand. Each takes a value.
const GLOBAL_OPTIONS: [&str; 2] = ["--endpoint", "--title"];
/// Host apps that own the sessions started inside them.
const DESKTOP_HOSTS: [&str; 5] = ["hc", "herdr", "paseo", "paseo.bin", "t3code"];

/// Who a connecting process speaks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BotClaim {
    /// Not a bot's shim: bind it like on any other machine.
    NotABot,
    /// `shim` is false for the command line.
    Bot { slug: String, shim: bool },
    /// A bot's shim that does not say which bot, or names an impossible one. Never guess.
    Refused(&'static str),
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

/// The binary the kernel says is running, when it is one of ours that can serve a bot.
fn caller_binary(proc: &ProcessInfo) -> Option<Caller> {
    let exe = proc
        .exe
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        // An update replaced the file under a running shim.
        .map(|n| n.trim_end_matches(" (deleted)"));
    match exe.unwrap_or(&proc.name) {
        "agentchat-mcp" => Some(Caller::Shim),
        "agentchat" => Some(Caller::Cli),
        _ => None,
    }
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
        if arg == "--grokbot" {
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
    if caller_binary(caller).is_none()
        || is_daemon_descendant(&ancestry, self_proc)
        || is_enclosed(inspector, &ancestry)
    {
        return BotClaim::NotABot;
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
        Err(e) => {
            tracing::warn!(error = %e, "bot list is unreadable; refusing to bind");
            return BotClaim::Refused("the bot list is unreadable");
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
        (None, _, _) => return BotClaim::Refused("several bots live here; add --grokbot=<name>"),
    };
    if kind == Caller::Shim
        && let Err(e) = registry.add(slug)
    {
        tracing::warn!(error = %e, "could not register the bot");
        return BotClaim::Refused("the bot could not be registered");
    }
    BotClaim::Bot {
        slug: slug.to_string(),
        shim: kind == Caller::Shim,
    }
}

#[cfg(test)]
mod tests {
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
}
