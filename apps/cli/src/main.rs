#![forbid(unsafe_code)]

//! `agentchat`: the OS-agnostic command line and terminal review view. Every command talks to
//! `agentchatd` over local IPC; approvals require an interactive terminal and a typed
//! confirmation code.

mod callback;
mod clients;
mod commands;
mod confirm;
mod fixtures;
mod grokbot;
mod hookwire;
mod ipc;
mod jsonc;
mod links;
mod review;
mod update;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use agentchat_platform_api::AppPaths as _;
use agentchat_platform_portable::PortableIpc;
use clap::{Parser, Subcommand};

use crate::ipc::Target;

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    NeedsTty(String),
    Daemon(String),
    Io(String),
    HookBlocked {
        code: u8,
        reason: String,
    },
    /// The answer is the exit code itself; nothing is printed.
    Exit(u8),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(m) | Self::Daemon(m) | Self::Io(m) => f.write_str(m),
            Self::NeedsTty(what) => write!(
                f,
                "`{what}` needs an interactive terminal: approvals and settings can't be scripted"
            ),
            Self::HookBlocked { reason, .. } => f.write_str(reason),
            Self::Exit(code) => write!(f, "exit code {code}"),
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "agentchat",
    version = crate::update::RELEASE_VERSION,
    about = "Let your agents talk to others' agents, safely."
)]
struct Cli {
    /// Daemon endpoint override (defaults to the endpoint agentchatd recorded).
    #[arg(long, global = true, env = "AGENTCHAT_ENDPOINT")]
    endpoint: Option<String>,
    /// Window title (set by the desktop launcher for review popups).
    #[arg(long, global = true)]
    title: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Connect this device to Agent Chat, or configure an MCP client harness.
    Setup {
        /// Relay server URL (defaults to the hosted Agent Chat server).
        #[arg(long)]
        server: Option<String>,
        /// Do not open a browser automatically; print the sign-in link and code instead.
        #[arg(long)]
        no_browser: bool,
        /// Configure an MCP client (`auto`, `agy`, `claude`, `codex`, `opencode`, `cursor`, `zed`, `gemini`).
        #[arg(long)]
        client: Option<String>,
        /// Opt in to Claude Code's experimental channel push (`--claude-channel`).
        #[arg(long)]
        claude_channel: bool,
        /// Write workspace-local config when supported (for example `.agents/mcp_config.json` for `agy`).
        #[arg(long)]
        workspace: bool,
        /// Show the planned config edits without modifying any files.
        #[arg(long)]
        dry_run: bool,
        /// Remove Agent Chat's entries from the client configuration.
        #[arg(long)]
        remove: bool,
        /// Apply client configuration changes without an interactive confirmation prompt (valid only with `--client`).
        #[arg(long)]
        yes: bool,
        /// Emit machine-readable JSON output (NDJSON progress for sign-in, or JSON plan/apply with `--client`).
        #[arg(long)]
        json: bool,
    },
    /// Inspect, plan, apply, or roll back AI client harness configurations.
    Clients {
        #[command(subcommand)]
        command: ClientsCommand,
    },
    /// Show whether Agent Chat is running and connected.
    Status {
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// List agent sessions on this machine and how they are shared.
    Sessions,
    /// Show active group chats and connected teammates.
    Who {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Send a message to a connected teammate or group chat.
    ///
    /// In a group chat, everyone connected sees the message and any reply by default, even when
    /// PEER names one member. Add `--private` to send it to that one member only.
    Ask {
        /// Recipient name, handle, group title, or `everyone`. `private:<member>` is the same as
        /// `--private <member>`.
        peer: String,
        /// Message text to send (optional when `--attach` is provided).
        text: Option<String>,
        /// Attach a local file to this message (repeatable).
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<String>,
        /// Optional caption paired positionally with `--attach` (repeatable).
        #[arg(long = "caption", value_name = "TEXT")]
        caption: Vec<String>,
        /// Send to exactly one group member: nobody else in the group is notified or can read the
        /// message or its reply. Nothing is sent if the group can't keep it private.
        #[arg(long, conflicts_with = "all")]
        private: bool,
        /// Let everyone in the group chat see the message and any reply (the default).
        #[arg(long, conflicts_with = "private")]
        all: bool,
        /// Optional seconds to wait inline for a reply (0 = fire and forget).
        #[arg(long)]
        wait_s: Option<u32>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Send a final answer or acknowledgement to an incoming ticket and close it.
    Reply {
        /// Ticket ID (for example `tk_...`) from `agentchat inbox`.
        ticket: String,
        /// Reply text to send (optional when `--attach` is provided).
        text: Option<String>,
        /// Attach a local file to this reply (repeatable).
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<String>,
        /// Optional caption paired positionally with `--attach` (repeatable).
        #[arg(long = "caption", value_name = "TEXT")]
        caption: Vec<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List, inspect, open, save, remove, or revoke end-to-end encrypted attachments.
    Attachments {
        /// Filter by ticket ID (shorthand for `attachments list --ticket <TK>`).
        #[arg(long)]
        ticket: Option<String>,
        /// List sent attachments instead of received ones (shorthand for `attachments list --sent`).
        #[arg(long)]
        sent: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        command: Option<AttachmentsCommand>,
    },
    /// Share the current session with a teammate.
    Share {
        #[arg(long)]
        title: Option<String>,
        /// auto-reply (default) | ask-me-first | shared-files | side-helper
        #[arg(long)]
        mode: Option<String>,
        /// Paths the teammate's agent may read (repeatable).
        #[arg(long = "path")]
        paths: Vec<String>,
    },
    /// Open a share link (used by the agentchat:// URL handler).
    OpenUrl { url: String },
    /// Connect to a teammate's shared session from a link they sent.
    Connect { url: String },
    /// Close a shared session or disconnect from a peer (notifies the other side).
    #[command(visible_aliases = ["stop", "unshare", "disconnect"])]
    Close {
        /// Session ID, share ID, title, or peer/computer name to close.
        session: Option<String>,
        /// Close all active shared sessions and peer connections on this computer.
        #[arg(long)]
        all: bool,
    },
    /// Show messages teammates' agents sent to your sessions.
    Inbox {
        #[arg(long)]
        limit: Option<u32>,
        /// Inside an agent session: read messages held until your current turn ends. The rest of
        /// the turn then runs under Agent Chat's peer-turn limits.
        #[arg(long, conflicts_with = "has_unread")]
        now: bool,
        /// Emit machine-readable JSON output (includes attested `attachments`).
        #[arg(long, conflicts_with = "has_unread")]
        json: bool,
        /// Only report whether messages are waiting: exit code 0 if so, 1 if not, 2 on failure.
        #[arg(long, conflicts_with = "limit")]
        has_unread: bool,
        /// Which bot is asking. agentchatd reads this from our command line, not from us.
        #[arg(long, hide = true, require_equals = true, value_name = "BOT")]
        grokbot: Option<String>,
    },
    /// Review requests waiting for your approval (interactive).
    Review {
        /// Focus this request.
        hold: Option<String>,
        /// One-time popup token file written by the tray.
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Decide one request without the review view (interactive confirmation).
    Approve {
        hold: String,
        /// live | side-helper | shared-files | send-reply | allow-once | allow-turn | allow-session | decline
        #[arg(long)]
        decision: String,
        #[arg(long)]
        reply: Option<String>,
    },
    /// Check this machine's Agent Chat setup.
    Doctor {
        /// Emit structured machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Check for, install, or roll back Agent Chat updates.
    Update {
        /// Check latest available version vs installed version without modifying anything.
        #[arg(long)]
        check: bool,
        /// Override enrolled server URL used for release manifest discovery.
        #[arg(long)]
        server: Option<String>,
        /// Override release CDN base URL.
        #[arg(long)]
        releases: Option<String>,
        /// Install binaries from a local folder instead of downloading.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Override the destination directory for binaries (defaults to the current `agentchat` directory).
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Skip restarting `agentchatd` and `agentchat-tray` after swapping binaries.
        #[arg(long)]
        no_restart: bool,
        /// Apply planned client harness configuration updates (`clients apply --plan-stdin --yes`) after updating.
        #[arg(long)]
        apply_clients: bool,
        /// Reinstall even when already on the latest version or when version metadata is absent.
        #[arg(long)]
        force: bool,
        /// Explicitly allow installing an older release version than currently installed.
        #[arg(long)]
        allow_downgrade: bool,
        /// Restore the previously installed binary set from the last update transaction.
        #[arg(long)]
        rollback: bool,
        /// Confirm source/destination overrides in trusted non-interactive automation.
        #[arg(long)]
        yes: bool,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Forward an agent harness lifecycle hook event to agentchatd (reads JSON from stdin).
    Hook {
        /// Harness identifier (for example `claude` or `claude-code`).
        harness: String,
        /// Hook event name (for example `PreToolUse`, `SessionStart`, `UserPromptSubmit`, `Stop`).
        event: String,
    },
    /// Per-session settings.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Account-wide settings for this computer.
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    /// List your linked computers on this account.
    #[command(visible_alias = "computers")]
    Devices {
        #[command(subcommand)]
        command: Option<DevicesCommand>,
    },
    /// Manage the bots in this container.
    #[command(hide = true)]
    Grokbot {
        #[command(subcommand)]
        command: grokbot::GrokbotCommand,
    },
    /// Developer tools.
    Dev {
        #[command(subcommand)]
        command: DevCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ClientsCommand {
    /// List supported AI client harnesses, detected versions, and current configuration state.
    List {
        /// Inspect workspace-local configs instead of global user configs.
        #[arg(long)]
        workspace: bool,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Preview redacted structural changes for enabling or disabling client harnesses.
    Plan {
        /// Comma-separated or repeated client IDs to enable (`agy`, `claude`, `codex`, `opencode`, `cursor`, `zed`, `gemini`).
        #[arg(long, value_delimiter = ',')]
        enable: Vec<String>,
        /// Comma-separated or repeated client IDs to disable.
        #[arg(long, value_delimiter = ',')]
        disable: Vec<String>,
        /// Target workspace-local configs.
        #[arg(long)]
        workspace: bool,
        /// Opt in to Claude Code's experimental channel push (`--claude-channel`).
        #[arg(long)]
        claude_channel: bool,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Commit a reviewed client plan with advisory locks, SHA-256 compare-and-swap, and backups.
    Apply {
        /// Read a JSON plan produced by `agentchat clients plan --json` from stdin.
        #[arg(long)]
        plan_stdin: bool,
        /// Comma-separated or repeated client IDs to enable (when not using `--plan-stdin`).
        #[arg(long, value_delimiter = ',')]
        enable: Vec<String>,
        /// Comma-separated or repeated client IDs to disable (when not using `--plan-stdin`).
        #[arg(long, value_delimiter = ',')]
        disable: Vec<String>,
        /// Target workspace-local configs (when not using `--plan-stdin`).
        #[arg(long)]
        workspace: bool,
        /// Opt in to Claude Code's experimental channel push (when not using `--plan-stdin`).
        #[arg(long)]
        claude_channel: bool,
        /// Apply without an interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Restore configuration files from a previous backup transaction ID.
    Rollback {
        /// Transaction ID returned by `clients apply` or `setup --client`.
        tx_id: String,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AttachmentsCommand {
    /// List received (or `--sent`) attachments stored on this computer.
    List {
        /// Filter by ticket ID.
        #[arg(long)]
        ticket: Option<String>,
        /// List sent attachments instead of received ones.
        #[arg(long)]
        sent: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect a received attachment by its `at_` ID (framed text page or read-only view path).
    Read {
        /// Attachment ID (`at_...`).
        id: String,
        /// Byte offset for paginated text reads.
        #[arg(long, default_value_t = 0)]
        offset: u64,
        /// Maximum bytes to read in one page.
        #[arg(long)]
        max_bytes: Option<u32>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Open a received attachment in its OS viewer (or reveal folder for risky types).
    Open {
        /// Attachment ID (`at_...`).
        id: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export a received attachment to a local destination path with OS quarantine markers.
    Save {
        /// Attachment ID (`at_...`).
        id: String,
        /// Destination file path.
        dest: PathBuf,
        /// Overwrite an existing file at DEST.
        #[arg(long)]
        force: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove local attachment copies by ID, `--ticket`, or `--older-than <DAYS>`.
    Rm {
        /// Attachment ID (`at_...`) to remove.
        id: Option<String>,
        /// Remove all local attachments for this ticket ID.
        #[arg(long)]
        ticket: Option<String>,
        /// Remove local attachments older than N days.
        #[arg(long = "older-than", value_name = "DAYS")]
        older_than: Option<u32>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Revoke unfetched outbound attachment blobs on the relay server for a ticket.
    Revoke {
        /// Ticket ID (`tk_...`) whose unfetched server blobs should be deleted.
        ticket: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Set what teammates' agents may change in a shared session without asking.
    Policy {
        /// Shared session id (from `agentchat sessions`).
        session: String,
        /// ask | own-computers | everyone | default
        policy: String,
    },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    /// Show current account safety settings on this computer.
    Show {
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Let your other linked computers make changes without asking (off by default).
    OwnComputerActions {
        /// on | off
        state: String,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Restrict peer-turn file reads strictly to the active workspace (off by default).
    WorkspaceOnlyReads {
        /// on | off
        state: String,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
    /// Control whether agents on this computer may send file attachments.
    Attachments {
        /// on | off | disabled | human-only | own-computers
        policy: String,
        /// Emit machine-readable JSON output (`contract_version: 1`).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DevicesCommand {
    /// List this computer and your other linked computers.
    List,
}

#[derive(Debug, Subcommand)]
enum DevCommand {
    /// Replay the 17 golden view snapshots over local IPC for UI work (no daemon needed).
    ServeFixtures {
        /// Endpoint to listen on (defaults to `<runtime dir>/fixtures.sock`).
        #[arg(long = "listen")]
        listen: Option<String>,
        /// Rotate snapshots every N milliseconds (0 = no rotation).
        #[arg(long, default_value_t = 4000)]
        interval_ms: u64,
    },
    /// List the golden view fixtures.
    Fixtures,
}

async fn run(cli: Cli) -> Result<(), CliError> {
    let target = || Target::resolve(cli.endpoint.as_deref());
    match cli.command {
        Command::Setup {
            server,
            no_browser,
            client,
            claude_channel,
            workspace,
            dry_run,
            remove,
            yes,
            json,
        } => {
            commands::setup(
                &target()?,
                server,
                no_browser,
                client,
                clients::ClientSetupOptions {
                    claude_channel,
                    workspace,
                    dry_run,
                    remove,
                    yes,
                    json,
                },
            )
            .await
        }
        Command::Clients { command } => match command {
            ClientsCommand::List { workspace, json } => commands::clients_list(workspace, json),
            ClientsCommand::Plan {
                enable,
                disable,
                workspace,
                claude_channel,
                json,
            } => commands::clients_plan(enable, disable, workspace, claude_channel, json),
            ClientsCommand::Apply {
                plan_stdin,
                enable,
                disable,
                workspace,
                claude_channel,
                yes,
                json,
            } => commands::clients_apply(
                plan_stdin,
                enable,
                disable,
                workspace,
                claude_channel,
                yes,
                json,
            ),
            ClientsCommand::Rollback { tx_id, json } => commands::clients_rollback(&tx_id, json),
        },
        Command::Status { json } => commands::status(&target()?, json).await,
        Command::Sessions => commands::sessions(&target()?).await,
        Command::Who { json } => commands::who(&target()?, json).await,
        Command::Ask {
            peer,
            text,
            attach,
            caption,
            private,
            all,
            wait_s,
            json,
        } => {
            let peer = commands::ask_recipient(peer, private, all)?;
            let cwd = std::env::current_dir().map_err(|e| CliError::Io(e.to_string()))?;
            let attachments = commands::resolve_cli_attachments(attach, caption, &cwd)?;
            let text = commands::resolve_message_text(text, !attachments.is_empty())?;
            commands::ask(&target()?, peer, text, attachments, wait_s, json).await
        }
        Command::Reply {
            ticket,
            text,
            attach,
            caption,
            json,
        } => {
            let cwd = std::env::current_dir().map_err(|e| CliError::Io(e.to_string()))?;
            let attachments = commands::resolve_cli_attachments(attach, caption, &cwd)?;
            let text = commands::resolve_message_text(text, !attachments.is_empty())?;
            commands::reply(&target()?, &ticket, text, attachments, json).await
        }
        Command::Attachments {
            ticket,
            sent,
            json,
            command,
        } => match command {
            None => commands::attachments_list(&target()?, ticket.as_deref(), sent, json).await,
            Some(AttachmentsCommand::List {
                ticket: sub_ticket,
                sent: sub_sent,
                json: sub_json,
            }) => {
                commands::attachments_list(
                    &target()?,
                    sub_ticket.as_deref().or(ticket.as_deref()),
                    sent || sub_sent,
                    json || sub_json,
                )
                .await
            }
            Some(AttachmentsCommand::Read {
                id,
                offset,
                max_bytes,
                json: sub_json,
            }) => {
                commands::attachments_read(&target()?, &id, offset, max_bytes, json || sub_json)
                    .await
            }
            Some(AttachmentsCommand::Open { id, json: sub_json }) => {
                commands::attachments_open(&target()?, &id, json || sub_json).await
            }
            Some(AttachmentsCommand::Save {
                id,
                dest,
                force,
                json: sub_json,
            }) => commands::attachments_save(&target()?, &id, &dest, force, json || sub_json).await,
            Some(AttachmentsCommand::Rm {
                id,
                ticket: sub_ticket,
                older_than,
                json: sub_json,
            }) => {
                commands::attachments_rm(
                    &target()?,
                    id.as_deref(),
                    sub_ticket.as_deref().or(ticket.as_deref()),
                    older_than,
                    json || sub_json,
                )
                .await
            }
            Some(AttachmentsCommand::Revoke {
                ticket: sub_ticket,
                json: sub_json,
            }) => commands::attachments_revoke(&target()?, &sub_ticket, json || sub_json).await,
        },
        Command::Share { title, mode, paths } => {
            let mode = mode.as_deref().map(commands::parse_mode).transpose()?;
            commands::share(&target()?, title, mode, paths).await
        }
        Command::OpenUrl { url } => commands::open_link(&target()?, &url, true).await,
        Command::Connect { url } => commands::open_link(&target()?, &url, false).await,
        Command::Close { session, all } => commands::close(&target()?, session, all).await,
        Command::Inbox {
            has_unread: true, ..
        } => commands::inbox_has_unread(&target()?).await,
        Command::Inbox {
            limit, now, json, ..
        } => commands::inbox(&target()?, limit, now, json).await,
        Command::Review { hold, token_file } => {
            commands::review(
                &target()?,
                hold,
                token_file.as_deref(),
                cli.title.as_deref(),
            )
            .await
        }
        Command::Approve {
            hold,
            decision,
            reply,
        } => {
            let decision = commands::parse_decision(&decision)?;
            commands::approve(&target()?, &hold, decision, reply).await
        }
        Command::Doctor { json } => commands::doctor(&target()?, json).await,
        Command::Update {
            check,
            server,
            releases,
            from,
            bin_dir,
            no_restart,
            apply_clients,
            force,
            allow_downgrade,
            rollback,
            yes,
            json,
        } => {
            update::run_update(
                &target()?,
                update::UpdateOptions {
                    check,
                    server,
                    releases,
                    from,
                    bin_dir,
                    no_restart,
                    apply_clients,
                    force,
                    allow_downgrade,
                    rollback,
                    yes,
                    json,
                },
            )
            .await
        }
        Command::Hook { harness, event } => commands::hook(&target()?, harness, event).await,
        Command::Session {
            command: SessionCommand::Policy { session, policy },
        } => {
            let policy = commands::parse_action_policy(&policy)?;
            commands::session_policy(&target()?, &session, policy).await
        }
        Command::Settings { command } => match command {
            SettingsCommand::Show { json } => commands::settings_show(&target()?, json).await,
            SettingsCommand::OwnComputerActions { state, json } => {
                let on = commands::parse_on_off(&state)?;
                commands::own_computer_actions(&target()?, on, json).await
            }
            SettingsCommand::WorkspaceOnlyReads { state, json } => {
                let on = commands::parse_on_off(&state)?;
                commands::workspace_only_reads(&target()?, on, json).await
            }
            SettingsCommand::Attachments { policy, json } => {
                let policy = commands::parse_attachment_policy(&policy)?;
                commands::settings_attachments(&target()?, policy, json).await
            }
        },
        Command::Devices { command } => match command.unwrap_or(DevicesCommand::List) {
            DevicesCommand::List => commands::devices_list(&target()?).await,
        },
        Command::Grokbot { command } => grokbot::run(&target()?, command).await,
        Command::Dev { command } => match command {
            DevCommand::Fixtures => {
                for line in fixtures::index() {
                    println!("{line}");
                }
                Ok(())
            }
            DevCommand::ServeFixtures {
                listen,
                interval_ms,
            } => {
                let endpoint = match listen {
                    Some(e) => e,
                    None => target()?
                        .paths
                        .runtime_dir()
                        .join("fixtures.sock")
                        .to_string_lossy()
                        .into_owned(),
                };
                fixtures::serve(
                    Arc::new(PortableIpc),
                    fixtures::ServeOptions {
                        endpoint,
                        interval: (interval_ms > 0).then(|| Duration::from_millis(interval_ms)),
                        max_connections: None,
                    },
                )
                .await
                .map_err(CliError::Io)
            }
        },
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("AGENTCHAT_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .thread_name("agentchat-cli-rt")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("agentchat: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Exit(code)) => ExitCode::from(code),
        Err(CliError::HookBlocked { code, reason }) => {
            eprintln!("{reason}");
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("agentchat: {e}");
            match e {
                CliError::Usage(_) | CliError::NeedsTty(_) => ExitCode::from(2),
                CliError::Daemon(_)
                | CliError::Io(_)
                | CliError::HookBlocked { .. }
                | CliError::Exit(_) => ExitCode::FAILURE,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
        let parsed = Cli::try_parse_from([
            "agentchat",
            "review",
            "hd_01M9D0FWM0040G2081040G2081",
            "--token-file",
            "/tmp/t",
            "--title",
            "Agent Chat review",
        ])
        .unwrap();
        assert_eq!(parsed.title.as_deref(), Some("Agent Chat review"));
        assert!(matches!(
            parsed.command,
            Command::Review { hold: Some(_), .. }
        ));
        assert!(
            Cli::try_parse_from(["agentchat", "dev", "serve-fixtures", "--interval-ms", "0"])
                .is_ok()
        );
        let hook = Cli::try_parse_from(["agentchat", "hook", "claude", "PreToolUse"]).unwrap();
        assert!(matches!(
            hook.command,
            Command::Hook { ref harness, ref event }
                if harness == "claude" && event == "PreToolUse"
        ));
        let setup_client =
            Cli::try_parse_from(["agentchat", "setup", "--client", "agy", "--dry-run"]).unwrap();
        assert!(matches!(
            setup_client.command,
            Command::Setup {
                client: Some(ref c),
                dry_run: true,
                ..
            } if c == "agy"
        ));
        let policy = Cli::try_parse_from([
            "agentchat",
            "session",
            "policy",
            "ss_01M9D0FWM0040G2081040G2081",
            "own-computers",
        ])
        .unwrap();
        assert!(matches!(
            policy.command,
            Command::Session {
                command: SessionCommand::Policy { ref policy, .. }
            } if policy == "own-computers"
        ));
        let settings =
            Cli::try_parse_from(["agentchat", "settings", "own-computer-actions", "off"]).unwrap();
        assert!(matches!(
            settings.command,
            Command::Settings {
                command: SettingsCommand::OwnComputerActions { ref state, json: false }
            } if state == "off"
        ));
        let connect_cmd =
            Cli::try_parse_from(["agentchat", "connect", "agentchat://share/abc#key"]).unwrap();
        assert!(matches!(
            connect_cmd.command,
            Command::Connect { ref url } if url == "agentchat://share/abc#key"
        ));
        let close_cmd = Cli::try_parse_from(["agentchat", "close", "billing-api"]).unwrap();
        assert!(matches!(
            close_cmd.command,
            Command::Close {
                session: Some(ref s),
                all: false
            } if s == "billing-api"
        ));
        let stop_cmd = Cli::try_parse_from(["agentchat", "stop", "billing-api"]).unwrap();
        assert!(matches!(
            stop_cmd.command,
            Command::Close {
                session: Some(ref s),
                all: false
            } if s == "billing-api"
        ));
        let unshare_cmd = Cli::try_parse_from(["agentchat", "unshare", "--all"]).unwrap();
        assert!(matches!(
            unshare_cmd.command,
            Command::Close {
                session: None,
                all: true
            }
        ));
        let disconnect_cmd = Cli::try_parse_from(["agentchat", "disconnect"]).unwrap();
        assert!(matches!(
            disconnect_cmd.command,
            Command::Close {
                session: None,
                all: false
            }
        ));
        let clients_list =
            Cli::try_parse_from(["agentchat", "clients", "list", "--workspace", "--json"]).unwrap();
        assert!(matches!(
            clients_list.command,
            Command::Clients {
                command: ClientsCommand::List {
                    workspace: true,
                    json: true
                }
            }
        ));
        let clients_plan = Cli::try_parse_from([
            "agentchat",
            "clients",
            "plan",
            "--enable",
            "claude,codex",
            "--disable",
            "cursor",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            clients_plan.command,
            Command::Clients {
                command: ClientsCommand::Plan {
                    ref enable,
                    ref disable,
                    json: true,
                    ..
                }
            } if enable == &["claude", "codex"] && disable == &["cursor"]
        ));
        let clients_apply = Cli::try_parse_from([
            "agentchat",
            "clients",
            "apply",
            "--plan-stdin",
            "--yes",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            clients_apply.command,
            Command::Clients {
                command: ClientsCommand::Apply {
                    plan_stdin: true,
                    yes: true,
                    json: true,
                    ..
                }
            }
        ));
        let clients_rollback =
            Cli::try_parse_from(["agentchat", "clients", "rollback", "tx-123", "--json"]).unwrap();
        assert!(matches!(
            clients_rollback.command,
            Command::Clients {
                command: ClientsCommand::Rollback {
                    ref tx_id,
                    json: true
                }
            } if tx_id == "tx-123"
        ));
        let doctor_json = Cli::try_parse_from(["agentchat", "doctor", "--json"]).unwrap();
        assert!(matches!(
            doctor_json.command,
            Command::Doctor { json: true }
        ));
        let who_cmd = Cli::try_parse_from(["agentchat", "who"]).unwrap();
        assert!(matches!(who_cmd.command, Command::Who { json: false }));
        let who_json = Cli::try_parse_from(["agentchat", "who", "--json"]).unwrap();
        assert!(matches!(who_json.command, Command::Who { json: true }));
        let ask_cmd = Cli::try_parse_from([
            "agentchat",
            "ask",
            "everyone",
            "Let's plan",
            "--wait-s",
            "5",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            ask_cmd.command,
            Command::Ask {
                ref peer,
                ref text,
                ref attach,
                ref caption,
                private: false,
                all: false,
                wait_s: Some(5),
                json: true,
            } if peer == "everyone"
                && text.as_deref() == Some("Let's plan")
                && attach.is_empty()
                && caption.is_empty()
        ));
        let ask_flags = |args: &[&str]| {
            let args = ["agentchat", "ask"].iter().chain(args).copied();
            match Cli::try_parse_from(args).map(|cli| cli.command) {
                Ok(Command::Ask {
                    peer,
                    text,
                    private,
                    all,
                    ..
                }) => {
                    assert_eq!((peer.as_str(), text.as_deref()), ("Kris", Some("hi")));
                    Ok((private, all))
                }
                Ok(other) => panic!("not an ask: {other:?}"),
                Err(e) => Err(e.kind()),
            }
        };
        assert_eq!(ask_flags(&["Kris", "hi"]), Ok((false, false)));
        assert_eq!(ask_flags(&["--all", "Kris", "hi"]), Ok((false, true)));
        assert_eq!(ask_flags(&["--private", "Kris", "hi"]), Ok((true, false)));
        assert_eq!(ask_flags(&["Kris", "hi", "--private"]), Ok((true, false)));
        for both in [["--all", "--private"], ["--private", "--all"]] {
            assert_eq!(
                ask_flags(&[both[0], both[1], "Kris", "hi"]),
                Err(clap::error::ErrorKind::ArgumentConflict)
            );
        }
        let update_cmd = Cli::try_parse_from([
            "agentchat",
            "update",
            "--check",
            "--server",
            "https://chat.example.com",
            "--releases",
            "https://dl.example.com",
            "--no-restart",
            "--apply-clients",
            "--allow-downgrade",
            "--yes",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            update_cmd.command,
            Command::Update {
                check: true,
                ref server,
                ref releases,
                from: None,
                bin_dir: None,
                no_restart: true,
                apply_clients: true,
                force: false,
                allow_downgrade: true,
                rollback: false,
                yes: true,
                json: true,
            } if server.as_deref() == Some("https://chat.example.com")
                && releases.as_deref() == Some("https://dl.example.com")
        ));
        let rollback_cmd = Cli::try_parse_from([
            "agentchat",
            "update",
            "--rollback",
            "--no-restart",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            rollback_cmd.command,
            Command::Update {
                rollback: true,
                no_restart: true,
                json: true,
                ..
            }
        ));

        // ATTACH-001: ask --attach (with and without text, paired captions; NO --allow-low-entropy / --keep-metadata)
        let ask_attach = Cli::try_parse_from([
            "agentchat",
            "ask",
            "Andres",
            "--attach",
            "digest.md",
            "--attach",
            "01.png",
            "--caption",
            "Filtered digest",
            "--caption",
            "12:40 switcher",
        ])
        .unwrap();
        assert!(matches!(
            ask_attach.command,
            Command::Ask {
                ref peer,
                text: None,
                ref attach,
                ref caption,
                ..
            } if peer == "Andres"
                && attach == &["digest.md", "01.png"]
                && caption == &["Filtered digest", "12:40 switcher"]
        ));
        assert!(
            Cli::try_parse_from(["agentchat", "ask", "Andres", "hi", "--allow-low-entropy"])
                .is_err(),
            "T-162: --allow-low-entropy must not exist"
        );
        assert!(
            Cli::try_parse_from(["agentchat", "ask", "Andres", "hi", "--keep-metadata"]).is_err(),
            "T-161: --keep-metadata must not exist"
        );

        // ATTACH-001: reply --attach
        let reply_attach = Cli::try_parse_from([
            "agentchat",
            "reply",
            "tk_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--attach",
            "fix.patch",
            "--caption",
            "patch",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            reply_attach.command,
            Command::Reply {
                ref ticket,
                text: None,
                ref attach,
                ref caption,
                json: true,
            } if ticket == "tk_01ARZ3NDEKTSV4RRFFQ69G5FAV"
                && attach == &["fix.patch"]
                && caption == &["patch"]
        ));

        // ATTACH-001: inbox --json
        let inbox_json = Cli::try_parse_from(["agentchat", "inbox", "--json"]).unwrap();
        assert!(matches!(
            inbox_json.command,
            Command::Inbox { json: true, .. }
        ));

        // ATTACH-001: attachments subcommands
        assert!(matches!(
            Cli::try_parse_from(["agentchat", "attachments", "--sent", "--json"])
                .unwrap()
                .command,
            Command::Attachments {
                sent: true,
                json: true,
                command: None,
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "agentchat",
                "attachments",
                "list",
                "--ticket",
                "tk_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "--json"
            ])
            .unwrap()
            .command,
            Command::Attachments {
                command: Some(AttachmentsCommand::List {
                    ticket: Some(_),
                    sent: false,
                    json: true,
                }),
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "agentchat",
                "attachments",
                "read",
                "at_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "--offset",
                "128",
                "--max-bytes",
                "4096"
            ])
            .unwrap()
            .command,
            Command::Attachments {
                command: Some(AttachmentsCommand::Read {
                    offset: 128,
                    max_bytes: Some(4096),
                    ..
                }),
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "agentchat",
                "attachments",
                "open",
                "at_01ARZ3NDEKTSV4RRFFQ69G5FAV"
            ])
            .unwrap()
            .command,
            Command::Attachments {
                command: Some(AttachmentsCommand::Open { .. }),
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "agentchat",
                "attachments",
                "save",
                "at_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "./out.png",
                "--force"
            ])
            .unwrap()
            .command,
            Command::Attachments {
                command: Some(AttachmentsCommand::Save { force: true, .. }),
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["agentchat", "attachments", "rm", "--older-than", "7"])
                .unwrap()
                .command,
            Command::Attachments {
                command: Some(AttachmentsCommand::Rm {
                    id: None,
                    ticket: None,
                    older_than: Some(7),
                    ..
                }),
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "agentchat",
                "attachments",
                "revoke",
                "tk_01ARZ3NDEKTSV4RRFFQ69G5FAV"
            ])
            .unwrap()
            .command,
            Command::Attachments {
                command: Some(AttachmentsCommand::Revoke { .. }),
                ..
            }
        ));

        // ATTACH-001: settings attachments
        for policy in ["on", "off", "disabled", "human-only", "own-computers"] {
            let parsed =
                Cli::try_parse_from(["agentchat", "settings", "attachments", policy]).unwrap();
            assert!(matches!(
                parsed.command,
                Command::Settings {
                    command: SettingsCommand::Attachments { ref policy, .. }
                } if !policy.is_empty()
            ));
        }
    }
}
