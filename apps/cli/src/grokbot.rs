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

/// Whether a `daemon.doctor` report comes from a managed container.
#[must_use]
pub fn is_managed_report(report: &Value) -> bool {
    report.get("runtime_profile").and_then(Value::as_str) == Some("grokbot")
}

/// The daemon's verdict when it is running, the hint otherwise.
async fn require_managed(target: &Target) -> Result<(), CliError> {
    let managed = match connect(target, None).await {
        Ok(client) => client
            .request::<_, Value>("daemon.doctor", &json!({}))
            .await
            .is_ok_and(|report| is_managed_report(&report)),
        Err(_) => is_hinted(&target.paths),
    };
    if managed {
        Ok(())
    } else {
        Err(CliError::Usage(
            "this command only works inside a Grokbot container".to_string(),
        ))
    }
}

fn wake_label(registry: &BotRegistry, bot: &str) -> &'static str {
    match registry.webhook(bot) {
        Ok(Some(_)) => "woken by its webhook",
        Ok(None) => "reads messages on its next turn or while listening",
        Err(_) => "has a damaged webhook; set it again",
    }
}

/// Extra `doctor` lines for a managed container: `(code, line)`.
#[must_use]
pub fn doctor_lines(paths: &PortablePaths) -> Vec<(&'static str, String)> {
    let registry = BotRegistry::new(&paths.state_dir());
    let mut lines = vec![(
        "grokbot_container",
        "Grokbot container: tool permissions are handled by the bot's own host".to_string(),
    )];
    match registry.list() {
        Ok(bots) => lines.extend(bots.iter().map(|bot| {
            (
                "grokbot_bot",
                format!("bot {bot}: {}", wake_label(&registry, bot)),
            )
        })),
        Err(e) => lines.push(("grokbot_bots", e.to_string())),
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

fn apply(
    registry: &BotRegistry,
    command: &GrokbotCommand,
    input: &mut dyn std::io::Read,
    out: &mut dyn std::io::Write,
) -> Result<(), CliError> {
    let text = match command {
        GrokbotCommand::Status | GrokbotCommand::List => {
            let bots = registry.list().map_err(bot_err)?;
            let lines: Vec<String> = bots
                .iter()
                .map(|bot| match command {
                    GrokbotCommand::List => bot.clone(),
                    _ => format!("{bot}: {}", wake_label(registry, bot)),
                })
                .collect();
            if lines.is_empty() {
                "No bots yet. Add one with `agentchat grokbot add <bot>`.".to_string()
            } else {
                lines.join("\n")
            }
        }
        GrokbotCommand::Add { bot } => {
            let added = registry.add(bot).map_err(bot_err)?;
            format!(
                "{} {bot}. Its MCP server command is:\n  {} --grokbot={bot}",
                if added { "Added" } else { "Already have" },
                Brand::CURRENT.bin_mcp
            )
        }
        GrokbotCommand::Remove { bot } => {
            if !registry.remove(bot).map_err(bot_err)? {
                return Err(CliError::Usage(format!("no bot named {bot}")));
            }
            format!("Removed {bot}.")
        }
        GrokbotCommand::SetWebhook { bot, .. } => {
            let webhook = read_webhook(input)?;
            registry.set_webhook(bot, &webhook).map_err(bot_err)?;
            format!("{bot} is now woken by its webhook.")
        }
        GrokbotCommand::ClearWebhook { bot } => {
            if registry.clear_webhook(bot).map_err(bot_err)? {
                format!("{bot} is no longer woken by a webhook.")
            } else {
                format!("{bot} has no webhook.")
            }
        }
    };
    writeln!(out, "{text}").map_err(|e| CliError::Io(e.to_string()))
}

pub async fn run(target: &Target, command: GrokbotCommand) -> Result<(), CliError> {
    require_managed(target).await?;
    let changes = !matches!(command, GrokbotCommand::Status | GrokbotCommand::List);
    if changes && refuse_if_confined(target, wall_clock_ms()).is_err() {
        // A teammate's message must not be able to redirect a bot's wake-ups.
        return Err(CliError::Daemon(
            "a bot is handling a connected message; try again when it finishes".to_string(),
        ));
    }
    apply(
        &BotRegistry::new(&target.paths.state_dir()),
        &command,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout(),
    )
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
    if before.connected && server.is_none() {
        let url = before.server_url.unwrap_or_default();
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
            &BotRegistry::new(&paths.state_dir()),
            &command,
            &mut input.as_bytes(),
            &mut out,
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
        set(r#"{"url":"https://hooks.example.com/SECRET","bearer":"SECRET","hmac_secret":"SECRET"}"#)
            .unwrap();
        for bad in [
            "",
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
        assert!(lines.iter().all(|(_, l)| !l.contains("SECRET")));

        let clear = || GrokbotCommand::ClearWebhook { bot: bot("it-bot") };
        assert!(call(&paths, clear(), "").unwrap().contains("no longer"));
        assert!(call(&paths, clear(), "").unwrap().contains("no webhook"));
        call(&paths, GrokbotCommand::Remove { bot: bot("it-bot") }, "").unwrap();
        assert!(call(&paths, GrokbotCommand::Remove { bot: bot("it-bot") }, "").is_err());
    }

    /// Answers the calls a first sign-in makes; `connected` turns true on the third status.
    async fn fake_daemon(endpoint: String) -> tokio::task::JoinHandle<Vec<String>> {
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
                            "running": true, "connected": statuses > 2, "server_url": null,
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
                    other => panic!("unexpected call {other}"),
                };
                let done = statuses > 2;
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
    fn only_a_managed_daemon_reports_the_profile() {
        assert!(is_managed_report(&json!({ "runtime_profile": "grokbot" })));
        assert!(!is_managed_report(&json!({ "ok": true })));
    }
}
