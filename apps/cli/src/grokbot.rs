//! `agentchat grokbot`: the bots that share one managed Grokbot container. Hidden from `--help` and
//! refused everywhere else, so nobody on an ordinary machine meets it.
//!
//! The bot list and webhooks are files the daemon reads again whenever it needs them, so nothing
//! here needs a restart.

use std::io::Read as _;
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_connector_api::bots::{BotError, BotRegistry, BotWebhook};
use agentchat_ipc_contract::DaemonStatusResult;
use agentchat_platform_api::{AppPaths as _, RuntimeProfile};
use agentchat_platform_portable::PortablePaths;
use agentchat_shell::client::DaemonClient;
use clap::Subcommand;
use serde_json::{Value, json};

use crate::CliError;
use crate::commands::{SETUP_WAIT, emit_ndjson, resolve_setup_server};
use crate::ipc::{Target, connect, connect_or_start};
use crate::update::manifest::wall_clock_ms;
use crate::update::refuse_if_confined;

const MAX_WEBHOOK_STDIN_BYTES: u64 = 8 * 1024;
const SIGN_IN_POLL: Duration = Duration::from_secs(1);

#[derive(Debug, Subcommand)]
pub enum GrokbotCommand {
    /// Show this container's bots and how each one is woken.
    Status,
    /// List bot names, one per line.
    List,
    /// Register a bot.
    Add { bot: String },
    /// Forget a bot and its webhook.
    Remove { bot: String },
    /// Wake a bot through its webhook. Reads the URL, or JSON with `url`, `bearer` and
    /// `hmac_secret`, from standard input.
    SetWebhook {
        bot: String,
        /// Required: the URL is a secret and does not belong on a command line.
        #[arg(long, required = true)]
        stdin: bool,
    },
    /// Stop waking a bot through its webhook.
    ClearWebhook { bot: String },
}

fn bot_err(e: BotError) -> CliError {
    match e {
        BotError::Invalid(m) => CliError::Usage(m),
        BotError::Damaged(_) | BotError::Io(_) => CliError::Io(e.to_string()),
    }
}

/// Whether this looks like a managed container: the installer's pin, or the environment override.
/// Only a hint, because the command line knows nothing about the operating system it runs on.
#[must_use]
pub fn is_hinted(paths: &PortablePaths) -> bool {
    paths.read_host_profile_pin() == Some(RuntimeProfile::Grokbot)
        || std::env::var(Brand::CURRENT.env_var("RUNTIME_PROFILE"))
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("grokbot"))
}

/// Offline local managed-container check used by `agentchat doctor` when the daemon is not
/// running. Requires a local Grokbot hint (`host-profile.json` or env) AND enforces the same
/// systemd desktop veto as `platform-linux::runtime::detect_runtime_profile` (Rule A6 clean).
#[must_use]
pub fn is_managed_offline(paths: &PortablePaths) -> bool {
    let runtime_root = paths.runtime_dir();
    is_managed_offline_with_root(
        paths,
        std::path::Path::new("/"),
        runtime_root.parent(),
        std::env::consts::OS == "linux",
    )
}

fn is_managed_offline_with_root(
    paths: &PortablePaths,
    root: &std::path::Path,
    runtime_parent: Option<&std::path::Path>,
    is_linux: bool,
) -> bool {
    if !is_linux {
        return false;
    }
    if std::env::var(Brand::CURRENT.env_var("RUNTIME_PROFILE"))
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("standard"))
    {
        return false;
    }
    if !is_hinted(paths) {
        return false;
    }
    if root.join("run/systemd/system").exists() {
        return false;
    }
    if runtime_parent.is_some_and(|d| d.join("systemd/private").exists()) {
        return false;
    }
    match std::fs::read_to_string(root.join("proc/1/comm")) {
        Ok(comm) => {
            let trimmed = comm.trim();
            !trimmed.is_empty() && trimmed != "systemd"
        }
        Err(_) => false,
    }
}

/// Whether a `daemon.doctor` report comes from a managed container.
#[must_use]
pub fn is_managed_report(report: &Value) -> bool {
    report.get("runtime_profile").and_then(Value::as_str) == Some("grokbot")
}

/// The daemon's verdict when it is running, the hint otherwise. The daemon also recognizes a
/// container that no installer has pinned.
pub async fn is_managed(target: &Target) -> bool {
    match connect(target, None).await {
        Ok(client) => client
            .request::<_, Value>("daemon.doctor", &json!({}))
            .await
            .is_ok_and(|report| is_managed_report(&report)),
        Err(_) => is_hinted(&target.paths),
    }
}

async fn require_managed(target: &Target) -> Result<(), CliError> {
    if is_managed(target).await {
        Ok(())
    } else {
        Err(CliError::Usage(
            "this command only works inside a Grokbot container".to_string(),
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Webhook {
    Working,
    Missing,
    Damaged,
}

fn webhook_state(registry: &BotRegistry, bot: &str) -> Webhook {
    match registry.webhook(bot) {
        Ok(None) => Webhook::Missing,
        Ok(Some(hook)) if hook.validate().is_ok() => Webhook::Working,
        Ok(Some(_)) | Err(_) => Webhook::Damaged,
    }
}

fn set_webhook_command(bot: &str) -> String {
    format!("agentchat grokbot set-webhook {bot} --stdin")
}

/// How a bot is woken, and whether that works. A bot between turns has nothing that could notice a
/// message, so a bot without a webhook is a problem to fix, not a slower way to work.
fn wake_label(registry: &BotRegistry, bot: &str) -> (bool, String) {
    let fix = set_webhook_command(bot);
    match webhook_state(registry, bot) {
        Webhook::Working => (true, "woken by its webhook".to_string()),
        Webhook::Missing => (
            false,
            format!(
                "WARNING: no webhook configured — will NOT wake automatically (reads messages only on its next manual turn). Set one with `{fix}`."
            ),
        ),
        Webhook::Damaged => (
            false,
            format!("has a damaged webhook; set it again with `{fix}`"),
        ),
    }
}

/// What `add` says about waking `bot`.
fn wake_advice(registry: &BotRegistry, bot: &str) -> String {
    let problem = match webhook_state(registry, bot) {
        Webhook::Working => return format!("{bot} is already woken by its webhook."),
        Webhook::Missing => "has no wake webhook configured",
        Webhook::Damaged => "has a damaged wake webhook",
    };
    format!(
        "WARNING: {bot} {problem} and will NOT wake automatically on incoming messages (stdio MCP alone cannot wake Grokbot between turns).\nCreate a Webhook Routine in Grokbot, then run:\n  {}",
        set_webhook_command(bot)
    )
}

/// Extra `doctor` lines for a managed container: `(ok, code, line)`.
#[must_use]
pub fn doctor_lines(paths: &PortablePaths) -> Vec<(bool, &'static str, String)> {
    let registry = BotRegistry::for_grokbot(&paths.data_dir(), &paths.state_dir());
    let mut lines = vec![(
        true,
        "grokbot_container",
        "Grokbot container: tool permissions are handled by the bot's own host".to_string(),
    )];
    match registry.list() {
        Ok(bots) => lines.extend(bots.iter().map(|bot| {
            let (ok, label) = wake_label(&registry, bot);
            (ok, "grokbot_bot", format!("bot {bot}: {label}"))
        })),
        Err(e) => lines.push((false, "grokbot_bots", e.to_string())),
    }
    lines
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MountEntry {
    dev: String,
    mount_point: String,
    fs_type: String,
}

fn unescape_mountinfo(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| matches!(b, b'0'..=b'7'))
        {
            let val =
                (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(char::from(val));
            i += 4;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    out
}

fn parse_mountinfo(raw: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let l: Vec<&str> = left.split_whitespace().collect();
        let r: Vec<&str> = right.split_whitespace().collect();
        if l.len() >= 5 && !r.is_empty() {
            out.push(MountEntry {
                dev: l[2].to_string(),
                mount_point: unescape_mountinfo(l[4]),
                fs_type: r[0].to_string(),
            });
        }
    }
    out
}

fn mount_for_path<'a>(path: &std::path::Path, mounts: &'a [MountEntry]) -> Option<&'a MountEntry> {
    let resolved = if path.exists() {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let path_str = resolved.to_string_lossy();
    mounts
        .iter()
        .filter(|m| {
            m.mount_point == "/"
                || path_str == m.mount_point
                || path_str
                    .strip_prefix(m.mount_point.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|m| m.mount_point.len())
}

fn is_ephemeral_fs(fs_type: &str) -> bool {
    matches!(fs_type, "tmpfs" | "ramfs")
}

/// Checks Linux mountinfo for ephemeral or split mounts on a Grokbot container so operators catch
/// misconfigured storage before a container restart wipes keys or databases.
#[must_use]
pub fn storage_durability_lines(paths: &PortablePaths) -> Vec<(bool, &'static str, String)> {
    if std::env::consts::OS != "linux" {
        return Vec::new();
    }
    let mountinfo = std::path::Path::new("/").join("proc/self/mountinfo");
    let Ok(raw) = std::fs::read_to_string(mountinfo) else {
        return Vec::new();
    };
    storage_durability_lines_from_mountinfo(&paths.data_dir(), &paths.state_dir(), &raw)
}

fn storage_durability_lines_from_mountinfo(
    data_dir: &std::path::Path,
    state_dir: &std::path::Path,
    mountinfo: &str,
) -> Vec<(bool, &'static str, String)> {
    let mounts = parse_mountinfo(mountinfo);
    let Some(data_m) = mount_for_path(data_dir, &mounts) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let has_other_persistent_mount = mounts.iter().any(|m| {
        m.mount_point != "/"
            && !is_ephemeral_fs(&m.fs_type)
            && !matches!(
                m.fs_type.as_str(),
                "proc"
                    | "sysfs"
                    | "devtmpfs"
                    | "devpts"
                    | "cgroup"
                    | "cgroup2"
                    | "mqueue"
                    | "hugetlbfs"
                    | "debugfs"
                    | "tracefs"
                    | "securityfs"
                    | "pstore"
                    | "autofs"
                    | "nsfs"
                    | "fusectl"
                    | "configfs"
            )
            && (m.mount_point == "/workspace" || m.mount_point.starts_with("/home"))
    });
    if is_ephemeral_fs(&data_m.fs_type)
        || (data_m.mount_point == "/" && data_m.fs_type == "overlay" && has_other_persistent_mount)
    {
        lines.push((
            false,
            "grokbot_storage",
            format!(
                "durable data dir {} sits on ephemeral {} ({}); set AGENTCHAT_HOME to a persistent volume so keys, database, and webhooks survive container restarts",
                data_dir.display(),
                data_m.fs_type,
                data_m.mount_point
            ),
        ));
    } else if let Some(state_m) = mount_for_path(state_dir, &mounts)
        && state_m.dev != data_m.dev
    {
        lines.push((
            true,
            "grokbot_storage",
            format!(
                "data dir ({}, {}) and state dir ({}, {}) are on separate mounts; keys and bot webhooks are co-located in {} beside agentchat.db",
                data_dir.display(),
                data_m.fs_type,
                state_dir.display(),
                state_m.fs_type,
                data_dir.display()
            ),
        ));
    }
    lines
}

/// Reads a bare URL or a JSON object. The text is a secret: no error repeats any of it.
fn parse_webhook(raw: &str) -> Result<BotWebhook, CliError> {
    let raw = raw.trim();
    if raw.starts_with('{') {
        return serde_json::from_str(raw).map_err(|_| {
            CliError::Usage(
                "expected JSON with `url` and optionally `bearer` and `hmac_secret`".to_string(),
            )
        });
    }
    Ok(BotWebhook {
        url: raw.to_string(),
        bearer: None,
        hmac_secret: None,
    })
}

fn read_webhook(input: &mut dyn std::io::Read) -> Result<BotWebhook, CliError> {
    let mut raw = String::new();
    input
        .take(MAX_WEBHOOK_STDIN_BYTES)
        .read_to_string(&mut raw)
        .map_err(|e| CliError::Io(format!("read standard input: {e}")))?;
    parse_webhook(&raw)
}

/// `allow_change` runs right before anything is written, after all input was read: a turn may start
/// while `set-webhook` waits for its input.
fn apply(
    registry: &BotRegistry,
    command: &GrokbotCommand,
    input: &mut dyn std::io::Read,
    out: &mut dyn std::io::Write,
    allow_change: &dyn Fn() -> Result<(), CliError>,
) -> Result<(), CliError> {
    let text = match command {
        GrokbotCommand::Status | GrokbotCommand::List => {
            let bots = registry.list().map_err(bot_err)?;
            let lines: Vec<String> = bots
                .iter()
                .map(|bot| match command {
                    GrokbotCommand::List => bot.clone(),
                    _ => format!("{bot}: {}", wake_label(registry, bot).1),
                })
                .collect();
            if lines.is_empty() {
                "No bots yet. Add one with `agentchat grokbot add <bot>`.".to_string()
            } else {
                lines.join("\n")
            }
        }
        GrokbotCommand::Add { bot } => {
            allow_change()?;
            let added = registry.add(bot).map_err(bot_err)?;
            format!(
                "{} {bot}. Its MCP server command is:\n  {} --grokbot={bot}\n{}",
                if added { "Added" } else { "Already have" },
                Brand::CURRENT.bin_mcp,
                wake_advice(registry, bot)
            )
        }
        GrokbotCommand::Remove { bot } => {
            allow_change()?;
            if !registry.remove(bot).map_err(bot_err)? {
                return Err(CliError::Usage(format!("no bot named {bot}")));
            }
            format!("Removed {bot}.")
        }
        GrokbotCommand::SetWebhook { bot, .. } => {
            let webhook = read_webhook(input)?;
            allow_change()?;
            registry.set_webhook(bot, &webhook).map_err(bot_err)?;
            format!("{bot} is now woken by its webhook.")
        }
        GrokbotCommand::ClearWebhook { bot } => {
            allow_change()?;
            if registry.clear_webhook(bot).map_err(bot_err)? {
                format!(
                    "{bot} is no longer woken by a webhook. It will no longer wake automatically on incoming messages until you run `{}`.",
                    set_webhook_command(bot)
                )
            } else {
                format!("{bot} has no webhook.")
            }
        }
    };
    writeln!(out, "{text}").map_err(|e| CliError::Io(e.to_string()))
}

pub async fn run(target: &Target, command: GrokbotCommand) -> Result<(), CliError> {
    require_managed(target).await?;
    apply(
        &BotRegistry::for_grokbot(&target.paths.data_dir(), &target.paths.state_dir()),
        &command,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout(),
        &|| refuse_during_a_turn(target),
    )
}

/// A teammate's message must not be able to redirect a bot's wake-ups.
fn refuse_during_a_turn(target: &Target) -> Result<(), CliError> {
    refuse_if_confined(target, wall_clock_ms()).map_err(|_| {
        CliError::Daemon(
            "a bot is handling a connected message; try again when it finishes".to_string(),
        )
    })
}

/// First-time sign-in without a terminal. Prints a link and a code for a person to confirm in
/// their own browser, then waits for the connection.
pub async fn setup_without_terminal(
    target: &Target,
    server: Option<String>,
    json_out: bool,
) -> Result<(), CliError> {
    let client = connect_or_start(target, None).await?;
    sign_in(&client, server, json_out, &mut std::io::stdout()).await
}

/// Whether two server addresses are the same apart from letter case in the scheme and host, and
/// a slash at the end.
fn same_server(a: &str, b: &str) -> bool {
    let normal = |raw: &str| {
        let raw = raw.trim().trim_end_matches('/');
        url::Url::parse(raw).map_or_else(|_| raw.to_string(), String::from)
    };
    normal(a) == normal(b)
}

async fn sign_in(
    client: &DaemonClient,
    server: Option<String>,
    json_out: bool,
    out: &mut (dyn std::io::Write + Send),
) -> Result<(), CliError> {
    let daemon = |e: agentchat_shell::ShellError| CliError::Daemon(e.to_string());
    let status = async || {
        client
            .request::<_, DaemonStatusResult>("daemon.status", &json!({}))
            .await
            .map_err(daemon)
    };
    let mut say = |event: Value, line: String| {
        if json_out {
            emit_ndjson(out, &event)
        } else {
            writeln!(out, "{line}")
                .and_then(|()| out.flush())
                .map_err(|e| CliError::Io(e.to_string()))
        }
    };

    let before = status().await?;
    let current = before.server_url.as_deref().unwrap_or_default();
    // The installer prints a command that names the server, and running it again must be harmless.
    if before.connected && server.as_deref().is_none_or(|s| same_server(s, current)) {
        let url = current;
        return say(
            json!({ "event": "already_signed_in", "server": url }),
            format!("Already connected to {url}."),
        );
    }
    let url = resolve_setup_server(server, before.server_url.as_deref());
    client
        .request::<_, Value>("setup.set_server", &json!({ "url": url }))
        .await
        .map_err(daemon)?;
    let login: Value = client
        .request("setup.start_login", &json!({}))
        .await
        .map_err(daemon)?;
    let field = |name: &str| login.get(name).and_then(Value::as_str).unwrap_or_default();
    let (link, code) = (field("verification_uri"), field("user_code"));
    if link.is_empty() || code.is_empty() {
        return Err(CliError::Daemon("the server sent no sign-in link".into()));
    }
    say(
        json!({ "event": "browser_opened", "url": link, "fallback_code": code, "callback": false }),
        format!(
            "Ask the owner to open {link} in their browser and confirm the code {code}.\nWaiting for them to confirm..."
        ),
    )?;
    let wait = login
        .get("expires_in_s")
        .and_then(Value::as_u64)
        .map_or(SETUP_WAIT, Duration::from_secs)
        .min(SETUP_WAIT);
    let deadline = tokio::time::Instant::now() + wait;
    while !status().await?.connected {
        if tokio::time::Instant::now() >= deadline {
            return Err(CliError::Daemon("sign-in was not confirmed in time".into()));
        }
        tokio::time::sleep(SIGN_IN_POLL).await;
    }
    say(
        json!({ "event": "signed_in", "server": url }),
        format!("Signed in to {url}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> (tempfile::TempDir, PortablePaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = PortablePaths::rooted(dir.path());
        (dir, paths)
    }

    fn call(
        paths: &PortablePaths,
        command: GrokbotCommand,
        input: &str,
    ) -> Result<String, CliError> {
        let mut out = Vec::new();
        apply(
            &BotRegistry::for_grokbot(&paths.data_dir(), &paths.state_dir()),
            &command,
            &mut input.as_bytes(),
            &mut out,
            &|| Ok(()),
        )?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn bot(name: &str) -> String {
        name.to_string()
    }

    #[test]
    fn a_bot_is_added_given_a_webhook_and_removed() {
        let (_dir, paths) = paths();
        let added = call(&paths, GrokbotCommand::Add { bot: bot("it-bot") }, "").unwrap();
        assert!(added.contains("agentchat-mcp --grokbot=it-bot"), "{added}");
        assert_eq!(call(&paths, GrokbotCommand::List, "").unwrap(), "it-bot\n");

        let set = |input: &str| {
            call(
                &paths,
                GrokbotCommand::SetWebhook {
                    bot: bot("it-bot"),
                    stdin: true,
                },
                input,
            )
        };
        set("https://hooks.example.com/SECRET\n").unwrap();
        let status = call(&paths, GrokbotCommand::Status, "").unwrap();
        assert_eq!(status, "it-bot: woken by its webhook\n");
        set(r#"{"url":"https://hooks.example.com/SECRET","bearer":"SECRET_TOKEN_01","hmac_secret":"SECRET_HMAC_001"}"#)
            .unwrap();
        for bad in [
            "",
            r#"{"url":"https://hooks.example.com/SECRET","bearer":"SECRET"}"#,
            "http://hooks.example.com/SECRET",
            "https://10.0.0.1/SECRET",
            r#"{"link":"SECRET"}"#,
        ] {
            let err = set(bad).unwrap_err();
            assert!(matches!(err, CliError::Usage(_)), "{bad}");
            assert!(!err.to_string().contains("SECRET"), "{err}");
        }
        let lines = doctor_lines(&paths);
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|(ok, _, l)| *ok && !l.contains("SECRET")));

        let clear = || GrokbotCommand::ClearWebhook { bot: bot("it-bot") };
        assert!(call(&paths, clear(), "").unwrap().contains("no longer"));
        assert!(call(&paths, clear(), "").unwrap().contains("no webhook"));
        call(&paths, GrokbotCommand::Remove { bot: bot("it-bot") }, "").unwrap();
        assert!(call(&paths, GrokbotCommand::Remove { bot: bot("it-bot") }, "").is_err());
    }

    #[test]
    fn a_bot_that_cannot_wake_is_a_warning_everywhere_until_it_has_a_webhook() {
        const FIX: &str = "agentchat grokbot set-webhook it-bot --stdin";
        let (_dir, paths) = paths();
        let run = |command, input: &str| call(&paths, command, input).unwrap();
        let add = || run(GrokbotCommand::Add { bot: bot("it-bot") }, "");
        let set = || {
            let command = GrokbotCommand::SetWebhook {
                bot: bot("it-bot"),
                stdin: true,
            };
            run(command, "https://hooks.example.com/SECRET")
        };
        let assert_warned = || {
            let status = run(GrokbotCommand::Status, "");
            assert!(status.starts_with("it-bot: WARNING: "), "{status}");
            assert!(status.contains("will NOT wake"), "{status}");
            assert!(status.contains(FIX), "{status}");
            let (ok, code, line) = doctor_lines(&paths).remove(1);
            assert_eq!((ok, code), (false, "grokbot_bot"));
            assert!(line.contains("WARNING") && line.contains(FIX), "{line}");
        };

        for start in ["Added it-bot.", "Already have it-bot."] {
            let shown = add();
            assert!(shown.starts_with(start), "{shown}");
            assert!(shown.contains("agentchat-mcp --grokbot=it-bot\n"));
            assert!(
                shown.contains("WARNING: it-bot has no wake webhook"),
                "{shown}"
            );
            assert!(shown.ends_with(&format!("\n  {FIX}\n")), "{shown}");
        }
        assert_warned();

        set();
        let shown = add();
        assert!(!shown.contains("WARNING"), "{shown}");
        assert!(shown.ends_with("it-bot is already woken by its webhook.\n"));
        assert_eq!(
            run(GrokbotCommand::Status, ""),
            "it-bot: woken by its webhook\n"
        );
        assert_eq!(
            doctor_lines(&paths).remove(1),
            (
                true,
                "grokbot_bot",
                "bot it-bot: woken by its webhook".to_string()
            )
        );

        let cleared = run(GrokbotCommand::ClearWebhook { bot: bot("it-bot") }, "");
        assert!(cleared.contains(FIX), "{cleared}");
        assert_warned();

        // Scripts read this one.
        run(GrokbotCommand::Add { bot: bot("lead") }, "");
        assert_eq!(run(GrokbotCommand::List, ""), "it-bot\nlead\n");
    }

    #[test]
    fn doctor_reports_a_damaged_list_or_webhook() {
        let (_dir, paths) = paths();
        call(&paths, GrokbotCommand::Add { bot: bot("it-bot") }, "").unwrap();
        let dir = paths.data_dir().join("grokbot");
        std::fs::create_dir_all(dir.join("webhooks")).unwrap();
        for damaged in [r#"{"url":"http://hooks.example.com/SECRET"}"#, "{"] {
            std::fs::write(dir.join("webhooks/it-bot.json"), damaged).unwrap();
            let lines = doctor_lines(&paths);
            let (ok, code, line) = &lines[1];
            assert_eq!((*ok, *code), (false, "grokbot_bot"));
            assert!(
                line.contains("damaged") && !line.contains("SECRET"),
                "{line}"
            );
            assert!(line.contains("agentchat grokbot set-webhook it-bot --stdin"));
            let added = call(&paths, GrokbotCommand::Add { bot: bot("it-bot") }, "").unwrap();
            assert!(
                added.contains("WARNING: it-bot has a damaged wake webhook")
                    && !added.contains("SECRET"),
                "{added}"
            );
        }
        std::fs::write(dir.join("bots.json"), "[]").unwrap();
        let lines = doctor_lines(&paths);
        assert_eq!((lines[1].0, lines[1].1), (false, "grokbot_bots"));
    }

    #[test]
    fn a_turn_that_starts_while_set_webhook_reads_its_input_blocks_it() {
        /// Input whose arrival coincides with the start of a turn.
        struct TurnStarts<'a>(&'a std::path::Path, &'a [u8]);
        impl std::io::Read for TurnStarts<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::fs::create_dir_all(self.0)?;
                let marker = json!({ "expires_at": wall_clock_ms() + 60_000 }).to_string();
                std::fs::write(self.0.join("turn.json"), marker)?;
                self.1.read(buf)
            }
        }
        let (dir, paths) = paths();
        call(&paths, GrokbotCommand::Add { bot: bot("it-bot") }, "").unwrap();
        // The daemon listens somewhere the portable paths do not know, and the caller names an
        // endpoint of its own.
        let live = dir.path().join("live");
        std::fs::create_dir_all(paths.state_dir()).unwrap();
        std::fs::write(
            paths.state_dir().join("daemon.endpoint"),
            live.join("daemon.sock").to_string_lossy().as_bytes(),
        )
        .unwrap();
        let target = Target {
            endpoint: dir
                .path()
                .join("fake/daemon.sock")
                .to_string_lossy()
                .into_owned(),
            paths: paths.clone(),
            cookie: None,
            explicit_endpoint: true,
        };
        let registry = BotRegistry::for_grokbot(&paths.data_dir(), &paths.state_dir());
        let set = |input: &mut dyn std::io::Read| {
            apply(
                &registry,
                &GrokbotCommand::SetWebhook {
                    bot: bot("it-bot"),
                    stdin: true,
                },
                input,
                &mut Vec::new(),
                &|| refuse_during_a_turn(&target),
            )
        };
        let url = b"https://hooks.example.com/x";
        let err = set(&mut TurnStarts(&live.join("confine"), url)).unwrap_err();
        assert!(
            err.to_string().contains("handling a connected message"),
            "{err}"
        );
        assert_eq!(registry.webhook("it-bot").unwrap(), None);
        std::fs::remove_dir_all(&live).unwrap();
        set(&mut &url[..]).unwrap();
        assert!(registry.webhook("it-bot").unwrap().is_some());
    }

    /// Answers the calls a first sign-in makes; `connected` turns true on the third status.
    async fn fake_daemon(endpoint: String) -> tokio::task::JoinHandle<Vec<String>> {
        fake_daemon_connected_after(endpoint, 2).await
    }

    async fn fake_daemon_connected_after(
        endpoint: String,
        waits: usize,
    ) -> tokio::task::JoinHandle<Vec<String>> {
        use agentchat_ipc_contract::{JsonRpcRequest, JsonRpcResponse};
        use agentchat_platform_api::LocalIpc as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let listener = agentchat_platform_portable::PortableIpc
            .bind(&endpoint)
            .await
            .unwrap();
        tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut lines = BufReader::new(r).lines();
            let (mut seen, mut statuses) = (Vec::new(), 0);
            while let Some(line) = lines.next_line().await.unwrap() {
                let req: JsonRpcRequest = serde_json::from_str(&line).unwrap();
                let result = match req.method.as_str() {
                    "daemon.status" => {
                        statuses += 1;
                        json!({
                            "running": true, "connected": statuses > waits,
                            "server_url": (statuses > waits).then_some("https://chat.example.com"),
                            "active_sessions": 0, "pending_holds": 0, "paused": false,
                        })
                    }
                    "setup.set_server" => {
                        assert_eq!(req.params["url"], "https://chat.example.com");
                        json!({ "ok": true })
                    }
                    "setup.start_login" => json!({
                        "device_code": "PRIVATE", "user_code": "ABCD-1234",
                        "verification_uri": "https://chat.example.com/link",
                        "expires_in_s": 60, "interval_s": 1,
                    }),
                    "daemon.hello" => json!({ "ipc_version": 1, "view_contract": 1 }),
                    "daemon.doctor" => json!({ "runtime_profile": "grokbot" }),
                    other => panic!("unexpected call {other}"),
                };
                let done = statuses > waits;
                seen.push(req.method);
                let mut reply = serde_json::to_vec(&JsonRpcResponse {
                    jsonrpc: "2.0".into(),
                    id: req.id,
                    result: Some(result),
                    error: None,
                })
                .unwrap();
                reply.push(b'\n');
                w.write_all(&reply).await.unwrap();
                if done {
                    break;
                }
            }
            seen
        })
    }

    #[tokio::test]
    async fn sign_in_prints_the_link_and_waits_for_the_connection() {
        for json_out in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let endpoint = dir.path().join("d.sock").to_string_lossy().into_owned();
            let server = fake_daemon(endpoint.clone()).await;
            let client =
                DaemonClient::connect(&agentchat_platform_portable::PortableIpc, &endpoint)
                    .await
                    .unwrap();
            let mut out = Vec::new();
            let url = Some("https://chat.example.com".to_string());
            sign_in(&client, url, json_out, &mut out).await.unwrap();
            let shown = String::from_utf8(out).unwrap();
            assert!(shown.contains("https://chat.example.com/link"), "{shown}");
            assert!(shown.contains("ABCD-1234"), "{shown}");
            assert!(!shown.contains("PRIVATE"), "{shown}");
            let end = if json_out {
                "signed_in"
            } else {
                "Signed in to"
            };
            assert!(shown.contains(end), "{shown}");
            let calls = server.await.unwrap();
            assert_eq!(
                calls[..3],
                ["daemon.status", "setup.set_server", "setup.start_login"]
            );
        }
    }

    #[tokio::test]
    async fn signing_in_again_to_the_same_server_changes_nothing() {
        for server in [
            None,
            Some("https://chat.example.com/"),
            Some("HTTPS://Chat.Example.com"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let endpoint = dir.path().join("d.sock").to_string_lossy().into_owned();
            let daemon = fake_daemon_connected_after(endpoint.clone(), 0).await;
            let client =
                DaemonClient::connect(&agentchat_platform_portable::PortableIpc, &endpoint)
                    .await
                    .unwrap();
            let mut out = Vec::new();
            sign_in(&client, server.map(Into::into), false, &mut out)
                .await
                .unwrap();
            let shown = String::from_utf8(out).unwrap();
            assert_eq!(shown, "Already connected to https://chat.example.com.\n");
            assert_eq!(daemon.await.unwrap(), ["daemon.status"]);
        }
        assert!(!same_server(
            "https://chat.example.com",
            "https://chat.example.com:8443"
        ));
        assert!(!same_server(
            "https://chat.example.com/a",
            "https://chat.example.com/A"
        ));
    }

    #[tokio::test]
    async fn a_running_daemon_can_vouch_for_a_container_nobody_pinned() {
        let (dir, paths) = paths();
        let endpoint = dir.path().join("d.sock").to_string_lossy().into_owned();
        let target = Target {
            endpoint: endpoint.clone(),
            paths,
            cookie: Some("00".repeat(32)),
            explicit_endpoint: true,
        };
        assert!(!is_managed(&target).await);
        let _daemon = fake_daemon(endpoint).await;
        assert!(!is_hinted(&target.paths));
        assert!(is_managed(&target).await);
    }

    #[test]
    fn the_hint_needs_the_installers_pin() {
        let (_dir, paths) = paths();
        assert!(!is_hinted(&paths));
        std::fs::create_dir_all(paths.config_dir()).unwrap();
        std::fs::write(
            paths.host_profile_path(),
            r#"{"version": 1, "runtime_profile": "grokbot"}"#,
        )
        .unwrap();
        assert!(is_hinted(&paths));
    }

    #[test]
    fn offline_managed_check_honors_pin_and_systemd_desktop_veto() {
        let (_dir, paths) = paths();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("proc/1")).unwrap();
        std::fs::write(root.path().join("proc/1/comm"), "tini\n").unwrap();

        // Without host-profile.json pin, offline check stays false.
        assert!(!is_managed_offline_with_root(
            &paths,
            root.path(),
            None,
            true
        ));

        // With host-profile.json pin in a non-systemd container, offline check is true.
        std::fs::create_dir_all(paths.config_dir()).unwrap();
        std::fs::write(
            paths.host_profile_path(),
            r#"{"version": 1, "runtime_profile": "grokbot"}"#,
        )
        .unwrap();
        assert!(is_managed_offline_with_root(
            &paths,
            root.path(),
            None,
            true
        ));
        // Non-Linux always false.
        assert!(!is_managed_offline_with_root(
            &paths,
            root.path(),
            None,
            false
        ));

        // Systemd desktop veto: /run/systemd/system overrides copied host-profile.json.
        std::fs::create_dir_all(root.path().join("run/systemd/system")).unwrap();
        assert!(!is_managed_offline_with_root(
            &paths,
            root.path(),
            None,
            true
        ));
        std::fs::remove_dir_all(root.path().join("run")).unwrap();

        // Systemd desktop veto: PID 1 == systemd overrides copied host-profile.json.
        std::fs::write(root.path().join("proc/1/comm"), "systemd\n").unwrap();
        assert!(!is_managed_offline_with_root(
            &paths,
            root.path(),
            None,
            true
        ));
        std::fs::write(root.path().join("proc/1/comm"), "tini\n").unwrap();

        // Systemd user manager veto: <runtime_parent>/systemd/private.
        let runtime = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(runtime.path().join("systemd")).unwrap();
        std::fs::write(runtime.path().join("systemd/private"), "").unwrap();
        assert!(!is_managed_offline_with_root(
            &paths,
            root.path(),
            Some(runtime.path()),
            true,
        ));
    }

    #[test]
    fn only_a_managed_daemon_reports_the_profile() {
        assert!(is_managed_report(&json!({ "runtime_profile": "grokbot" })));
        assert!(!is_managed_report(&json!({ "ok": true })));
    }

    #[test]
    fn storage_durability_detects_ephemeral_and_split_mounts() {
        // Synthetic mountinfo matching a typical container where `/` is overlay,
        // `/home/box/.local/share` is persistent ext4, and `/home/box/.local/state` is tmpfs.
        let mountinfo = "\
10 1 0:42 / / rw,relatime - overlay overlay rw
11 10 8:16 / /workspace rw,relatime - ext4 /dev/vdb rw
12 10 8:16 /share /home/box/.local/share rw,relatime - ext4 /dev/vdb rw
13 10 0:55 / /home/box/.local/state rw,nosuid,nodev - tmpfs tmpfs rw
";
        // Same persistent mount -> zero warnings.
        let same = storage_durability_lines_from_mountinfo(
            std::path::Path::new("/workspace/agent-chat/data"),
            std::path::Path::new("/workspace/agent-chat/state"),
            mountinfo,
        );
        assert!(same.is_empty(), "{same:?}");

        // Split mount (persistent data_dir, ephemeral state_dir) -> informational OK confirming
        // keys & webhooks live in data_dir beside agentchat.db.
        let split = storage_durability_lines_from_mountinfo(
            std::path::Path::new("/home/box/.local/share/agent-chat"),
            std::path::Path::new("/home/box/.local/state/agent-chat"),
            mountinfo,
        );
        assert_eq!(split.len(), 1, "{split:?}");
        assert!(split[0].0, "{split:?}");
        assert_eq!(split[0].1, "grokbot_storage");
        assert!(split[0].2.contains("separate mounts"), "{split:?}");

        // Ephemeral data_dir (tmpfs) -> failing check recommending AGENTCHAT_HOME.
        let ephemeral_tmpfs = storage_durability_lines_from_mountinfo(
            std::path::Path::new("/home/box/.local/state/agent-chat"),
            std::path::Path::new("/home/box/.local/state/agent-chat"),
            mountinfo,
        );
        assert_eq!(ephemeral_tmpfs.len(), 1, "{ephemeral_tmpfs:?}");
        assert!(!ephemeral_tmpfs[0].0, "{ephemeral_tmpfs:?}");
        assert!(
            ephemeral_tmpfs[0].2.contains("AGENTCHAT_HOME"),
            "{ephemeral_tmpfs:?}"
        );

        // Ephemeral root overlay while `/workspace` is persistent ext4 -> failing check.
        let ephemeral_overlay = storage_durability_lines_from_mountinfo(
            std::path::Path::new("/var/lib/agent-chat"),
            std::path::Path::new("/var/lib/agent-chat"),
            mountinfo,
        );
        assert_eq!(ephemeral_overlay.len(), 1, "{ephemeral_overlay:?}");
        assert!(!ephemeral_overlay[0].0, "{ephemeral_overlay:?}");
        assert!(
            ephemeral_overlay[0].2.contains("overlay"),
            "{ephemeral_overlay:?}"
        );
    }
}
