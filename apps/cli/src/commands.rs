//! The `agentchat` subcommands (all OS-agnostic, all over local IPC).

use std::path::Path;
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_ipc_contract::{
    ApprovalDecideParams, DaemonStatusResult, InboxParams, InboxResult, ShareOpenParams,
    ShareSessionParams, ShareSessionResult, ViewDispatchParams, ViewSubscribeParams,
};
use agentchat_platform_api::AppPaths as _;
use agentchat_platform_portable::ENDPOINT_FILE;
use agentchat_policy::OwnerDecision;
use agentchat_presenter::copy;
use agentchat_protocol::{AnsweringMode, HoldId};
use agentchat_shell::client::DaemonClient;
use agentchat_viewmodel::{Screen, ScreenState, SetupView, ViewIntent, ViewSnapshot};
use serde_json::{Value, json};

use crate::CliError;
use crate::confirm::{confirm_code, matches};
use crate::ipc::{Target, connect, require_tty, take_popup_token};
use crate::links::share_url;
use crate::review::{Action, ReviewState};

/// How long to wait for the daemon's first snapshot of a screen.
pub const SNAPSHOT_WAIT: Duration = Duration::from_secs(5);
/// How long `setup` waits for browser confirmation.
pub const SETUP_WAIT: Duration = Duration::from_secs(600);

fn daemon(e: impl std::fmt::Display) -> CliError {
    CliError::Daemon(e.to_string())
}

/// Subscribes and returns the first snapshot of `screen`.
async fn first_snapshot(
    client: &mut DaemonClient,
    screen: Screen,
) -> Result<ViewSnapshot, CliError> {
    let initial: Value = client
        .request(
            "view.subscribe",
            &ViewSubscribeParams {
                screens: vec![screen],
            },
        )
        .await
        .map_err(daemon)?;
    if let Some(s) = serde_json::from_value::<Vec<ViewSnapshot>>(initial)
        .unwrap_or_default()
        .into_iter()
        .next()
    {
        return Ok(s);
    }
    next_snapshot(client, SNAPSHOT_WAIT).await
}

async fn next_snapshot(
    client: &mut DaemonClient,
    wait: Duration,
) -> Result<ViewSnapshot, CliError> {
    tokio::time::timeout(wait, async {
        loop {
            let note = client
                .next_notification()
                .await
                .ok_or_else(|| CliError::Daemon("agentchatd closed the connection".into()))?;
            if note.method == "view.snapshot"
                && let Ok(s) = serde_json::from_value::<
                    agentchat_ipc_contract::ViewSnapshotNotification,
                >(note.params)
            {
                return Ok(s.snapshot);
            }
        }
    })
    .await
    .map_err(|_| CliError::Daemon("agentchatd did not send a view in time".into()))?
}

async fn dispatch(client: &DaemonClient, intent: ViewIntent) -> Result<(), CliError> {
    let _: Value = client
        .request("view.dispatch", &ViewDispatchParams { intent })
        .await
        .map_err(daemon)?;
    Ok(())
}

pub async fn status(target: &Target) -> Result<(), CliError> {
    let client = connect(target, None).await?;
    let s: DaemonStatusResult = client
        .request("daemon.status", &json!({}))
        .await
        .map_err(daemon)?;
    println!(
        "{} is {}",
        Brand::CURRENT.display_name,
        if s.running { "running" } else { "stopped" }
    );
    println!(
        "Team server: {}",
        s.server_url
            .as_deref()
            .unwrap_or("not set up (run `agentchat setup`)")
    );
    println!(
        "Connection: {}",
        if s.connected { "online" } else { "offline" }
    );
    println!("Sessions: {}", s.active_sessions);
    println!("Waiting for you: {}", s.pending_holds);
    if s.paused {
        println!("Sharing is paused.");
    }
    Ok(())
}

pub async fn sessions(target: &Target) -> Result<(), CliError> {
    require_tty("agentchat sessions")?;
    let mut client = connect(target, None).await?;
    let snap = first_snapshot(&mut client, Screen::Sessions).await?;
    let ScreenState::Sessions(view) = snap.state else {
        return Err(CliError::Daemon("unexpected view".into()));
    };
    println!("{}", view.headline);
    for row in view.sessions {
        let sharing = row.shared.as_ref().map_or_else(
            || "not shared".to_string(),
            |s| format!("shared · {}", copy::mode_label(s.mode)),
        );
        let wakes = if row.wakes_by_itself {
            ""
        } else {
            " · answers when you're back"
        };
        println!("  {} ({}) — {sharing}{wakes}", row.title, row.runs_in);
    }
    Ok(())
}

/// Parses `--mode`.
///
/// # Errors
/// Unknown mode names.
pub fn parse_mode(raw: &str) -> Result<AnsweringMode, CliError> {
    match raw {
        "ask-me-first" => Ok(AnsweringMode::AskMeFirst),
        "shared-files" => Ok(AnsweringMode::SharedContextOnly),
        "side-helper" => Ok(AnsweringMode::ReadOnlySideHelper),
        other => Err(CliError::Usage(format!(
            "unknown mode {other:?} (use ask-me-first, shared-files, or side-helper)"
        ))),
    }
}

pub async fn share(
    target: &Target,
    title: Option<String>,
    mode: Option<AnsweringMode>,
    paths: Vec<String>,
) -> Result<(), CliError> {
    require_tty("agentchat share")?;
    let client = connect(target, None).await?;
    let result: ShareSessionResult = client
        .request(
            "mcp.share_session",
            &ShareSessionParams {
                for_participant: None,
                title,
                mode,
                shared_paths: paths,
                ttl_s: None,
            },
        )
        .await
        .map_err(daemon)?;
    println!("Shared ({}).", copy::mode_label(result.mode));
    println!("Send this link to your teammate:\n  {}", result.share_url);
    if !result.wakes_by_itself {
        println!("This session can't be woken automatically; answers arrive when you're back.");
    }
    Ok(())
}

pub async fn open_link(target: &Target, raw: &str) -> Result<(), CliError> {
    let url =
        share_url(raw, Brand::CURRENT.url_scheme).map_err(|e| CliError::Usage(e.to_string()))?;
    let client = connect(target, None).await?;
    let _: Value = client
        .request("share.open", &ShareOpenParams { url })
        .await
        .map_err(daemon)?;
    println!("Share link accepted. It now appears in your sessions and tray.");
    Ok(())
}

pub async fn inbox(target: &Target, limit: Option<u32>) -> Result<(), CliError> {
    let client = connect(target, None).await?;
    let result: InboxResult = client
        .request(
            "mcp.inbox",
            &InboxParams {
                limit,
                include_notes: false,
            },
        )
        .await
        .map_err(daemon)?;
    if result.items.is_empty() {
        println!("No messages.");
    }
    for item in result.items {
        println!(
            "— {} {} ({})",
            item.from_display,
            copy::intent_phrase(item.intent),
            item.ticket
        );
        for line in item.framed_text.lines() {
            println!("  │ {line}");
        }
    }
    Ok(())
}

/// Parses `--decision`.
///
/// # Errors
/// Unknown decision names.
pub fn parse_decision(raw: &str) -> Result<OwnerDecision, CliError> {
    match raw {
        "live" => Ok(OwnerDecision::ApproveLive),
        "side-helper" => Ok(OwnerDecision::ApproveSideHelper),
        "shared-files" => Ok(OwnerDecision::ApproveSharedFiles),
        "send-reply" => Ok(OwnerDecision::SendEditedReply),
        "decline" => Ok(OwnerDecision::Decline),
        other => Err(CliError::Usage(format!(
            "unknown decision {other:?} (use live, side-helper, shared-files, send-reply, or decline)"
        ))),
    }
}

/// Builds the `approval.decide` request after the typed code matched.
///
/// # Errors
/// The typed code does not match.
pub fn decide_params(
    hold: HoldId,
    decision: OwnerDecision,
    reply: Option<String>,
    typed: &str,
) -> Result<ApprovalDecideParams, CliError> {
    let code = confirm_code(&hold);
    if !matches(typed, &code) {
        return Err(CliError::Usage(
            "confirmation code did not match; nothing was sent".into(),
        ));
    }
    if decision == OwnerDecision::SendEditedReply && reply.as_deref().is_none_or(str::is_empty) {
        return Err(CliError::Usage(
            "--reply is required with --decision send-reply".into(),
        ));
    }
    Ok(ApprovalDecideParams {
        hold,
        decision,
        edited_reply: reply,
        confirm_code: Some(code),
    })
}

pub async fn approve(
    target: &Target,
    hold: &str,
    decision: OwnerDecision,
    reply: Option<String>,
) -> Result<(), CliError> {
    require_tty("agentchat approve")?;
    let hold: HoldId = hold
        .parse()
        .map_err(|e| CliError::Usage(format!("not a request id: {e}")))?;
    let code = confirm_code(&hold);
    print!("Type {code} to confirm: ");
    std::io::Write::flush(&mut std::io::stdout()).map_err(|e| CliError::Io(e.to_string()))?;
    let mut typed = String::new();
    std::io::stdin()
        .read_line(&mut typed)
        .map_err(|e| CliError::Io(e.to_string()))?;
    let params = decide_params(hold, decision, reply, &typed)?;
    let client = connect(target, None).await?;
    let _: Value = client
        .request("approval.decide", &params)
        .await
        .map_err(daemon)?;
    println!("Done.");
    Ok(())
}

pub async fn setup(target: &Target, server: Option<String>) -> Result<(), CliError> {
    require_tty("agentchat setup")?;
    let mut client = connect(target, None).await?;
    let mut snap = first_snapshot(&mut client, Screen::Setup).await?;
    if let Some(url) = server {
        dispatch(&client, ViewIntent::SetServer { url }).await?;
        dispatch(&client, ViewIntent::StartSignIn).await?;
    }
    let deadline = tokio::time::Instant::now() + SETUP_WAIT;
    let mut last_code = None;
    loop {
        if let ScreenState::Setup(view) = &snap.state {
            match view {
                SetupView::Ready {
                    account,
                    server,
                    device_fp,
                } => {
                    println!("Signed in as {account} on {server}.");
                    println!("This device's safety number: {device_fp}");
                    return Ok(());
                }
                SetupView::ConfirmInBrowser { url, code } => {
                    if last_code.as_ref() != Some(code) {
                        println!("Open {url} and confirm the code {code}.");
                        last_code = Some(code.clone());
                    }
                }
                SetupView::EnterServer { error, default_url } => {
                    if let Some(e) = error {
                        println!("{e}");
                    }
                    if last_code.is_none() {
                        let hint = default_url.as_deref().unwrap_or("https://your-team-server");
                        println!("Run `agentchat setup --server {hint}` to connect.");
                        return Ok(());
                    }
                }
            }
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(CliError::Daemon("sign-in was not confirmed in time".into()));
        }
        snap = next_snapshot(&mut client, left).await?;
    }
}

pub async fn doctor(target: &Target) -> Result<(), CliError> {
    let state = target.paths.state_dir();
    let mut healthy = true;
    let mut check = |ok: bool, label: String| {
        healthy &= ok;
        println!("{} {label}", if ok { "✓" } else { "✗" });
    };
    check(
        state.is_dir(),
        format!("state directory {}", state.display()),
    );
    let recorded = state.join(ENDPOINT_FILE).is_file();
    check(
        true,
        format!(
            "daemon endpoint {}{}",
            target.endpoint,
            if recorded {
                ""
            } else {
                " (default; daemon has not recorded one)"
            }
        ),
    );
    check(
        target.cookie.is_some() || state.join("ipc.cookie").is_file(),
        "IPC cookie present".to_string(),
    );
    match connect(target, None).await {
        Ok(client) => match client
            .request::<_, DaemonStatusResult>("daemon.status", &json!({}))
            .await
        {
            Ok(s) => {
                check(true, "agentchatd answers".to_string());
                check(
                    s.server_url.is_some(),
                    format!(
                        "team server {}",
                        s.server_url.as_deref().unwrap_or("not configured")
                    ),
                );
                check(s.connected, "connected to peers".to_string());
            }
            Err(e) => check(false, format!("agentchatd status failed: {e}")),
        },
        Err(e) => check(false, format!("agentchatd unreachable: {e}")),
    }
    let bridge = target.paths.runtime_dir().join("ui-bridge.json");
    if bridge.is_file() {
        println!("  view bridge details: {}", bridge.display());
    }
    if healthy {
        Ok(())
    } else {
        Err(CliError::Daemon("some checks failed".into()))
    }
}

pub async fn review(
    target: &Target,
    focus: Option<String>,
    token_file: Option<&Path>,
    title: Option<&str>,
) -> Result<(), CliError> {
    require_tty("agentchat review")?;
    let popup = take_popup_token(token_file);
    let mut client = connect(target, popup).await?;
    let first = first_snapshot(&mut client, Screen::Approvals).await?;
    let mut state = ReviewState::new(focus.clone());
    if let ScreenState::Approvals(view) = first.state {
        state.apply(view, focus.as_deref());
    }
    let mut terminal = ratatui::try_init().map_err(|e| CliError::Io(e.to_string()))?;
    if let Some(title) = title {
        let _ = crossterm::execute!(std::io::stdout(), crossterm::terminal::SetTitle(title));
    }
    let (tx, mut keys) = tokio::sync::mpsc::channel(32);
    std::thread::spawn(move || {
        loop {
            match crossterm::event::read() {
                Ok(crossterm::event::Event::Key(k))
                    if k.kind == crossterm::event::KeyEventKind::Press =>
                {
                    if tx.blocking_send(k).is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });
    let result = loop {
        if let Err(e) = terminal.draw(|f| state.render(f)) {
            break Err(CliError::Io(e.to_string()));
        }
        tokio::select! {
            note = client.next_notification() => match note {
                None => break Err(CliError::Daemon("agentchatd closed the connection".into())),
                Some(n) if n.method == "view.snapshot" => {
                    if let Ok(s) = serde_json::from_value::<agentchat_ipc_contract::ViewSnapshotNotification>(n.params)
                        && let ScreenState::Approvals(view) = s.snapshot.state
                    {
                        state.apply(view, None);
                    }
                }
                Some(_) => {}
            },
            Some(k) = keys.recv() => match state.key(k) {
                Action::Quit => break Ok(()),
                Action::Dispatch { token, label } => {
                    if let Err(e) = dispatch(&client, ViewIntent::InvokeToken { token }).await {
                        state.set_status(format!("Couldn't send \"{label}\": {e}"));
                    }
                }
                Action::None => {}
            },
        }
    };
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_and_mode_parsing() {
        assert_eq!(parse_decision("decline").unwrap(), OwnerDecision::Decline);
        assert!(parse_decision("approve-everything").is_err());
        assert_eq!(
            parse_mode("shared-files").unwrap(),
            AnsweringMode::SharedContextOnly
        );
        assert!(parse_mode("root").is_err());
    }

    #[test]
    fn decide_requires_matching_code_and_reply_text() {
        let hold = HoldId::from_timestamp_and_random(5, [3; 10]);
        let code = confirm_code(&hold);
        assert!(decide_params(hold.clone(), OwnerDecision::Decline, None, "nope").is_err());
        let ok = decide_params(
            hold.clone(),
            OwnerDecision::Decline,
            None,
            &code.to_lowercase(),
        )
        .unwrap();
        assert_eq!(ok.confirm_code.as_deref(), Some(code.as_str()));
        assert!(decide_params(hold, OwnerDecision::SendEditedReply, None, &code).is_err());
    }
}
